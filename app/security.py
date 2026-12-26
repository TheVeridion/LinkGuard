"""Access, browser policy, error envelopes and in-process admission limits."""

import ipaddress
import logging
import math
import os
import re
import secrets
import time
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from fastapi.responses import JSONResponse
from starlette.datastructures import Headers

from .network import PolicyError, normalize_url


TOKEN_SYNTAX = re.compile(r"[A-Za-z0-9_-]{43,128}")
LOCAL_BINDS = {"127.0.0.1", "::1"}
SHARED_BINDS = LOCAL_BINDS | {"0.0.0.0", "::"}
SHARED_FIELDS = (
    "LINKGUARD_SHARED_ORIGIN", "LINKGUARD_TRUSTED_PROXY",
    "LINKGUARD_ANALYSIS_TOKEN", "LINKGUARD_EXTERNAL_TOKEN",
)
LOG = logging.getLogger("linkguard")
LIMITS = {
    "auth": ((20, 60),),
    "api": ((30, 60),),
    "active": ((10, 60), (60, 3600)),
    "active_egress": ((60, 60), (360, 3600)),
    "vt_total": ((4, 60), (500, 86400)),
    "rdap_lookup": ((6, 60), (60, 3600)),
    "vt_lookup": ((10, 60), (60, 3600)),
    "urlscan_lookup": ((10, 60), (60, 3600)),
}
ERRORS = {
    "invalid_host": (400, "Host não autorizado."),
    "invalid_length": (400, "Tamanho do corpo inválido."),
    "authentication_required": (401, "Credencial de análise necessária ou inválida."),
    "untrusted_peer": (403, "Origem de conexão não autorizada."),
    "invalid_origin": (403, "Origem da requisição não autorizada."),
    "operation_forbidden": (403, "A credencial não autoriza esta operação."),
    "not_found": (404, "Recurso não encontrado."),
    "method_not_allowed": (405, "Método não permitido."),
    "request_too_large": (413, "Corpo da requisição acima do limite."),
    "unsupported_media_type": (415, "Envie um corpo application/json sem compressão."),
    "invalid_input": (422, "URL ou opções de análise inválidas."),
    "rate_limited": (429, "Limite temporário de uso atingido."),
    "client_disconnected": (499, "O cliente encerrou a requisição."),
    "internal_error": (500, "Falha interna ao processar a requisição."),
    "busy": (503, "O analisador está ocupado. Tente novamente em instantes."),
    "deadline": (504, "O analisador atingiu o limite de tempo."),
}


class ConfigError(ValueError):
    pass


def parse_peer(value):
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


@dataclass(frozen=True)
class Settings:
    mode: str
    bind: str
    port: int
    origin: str | None = None
    trusted_proxy: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    analysis_token: str = field(default="", repr=False)
    external_token: str = field(default="", repr=False)
    offline: bool = True
    connection_ip_versions: frozenset[int] = frozenset({4, 6})

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None):
        env = os.environ if environ is None else environ
        mode = env.get("LINKGUARD_MODE", "local")
        if mode not in {"local", "shared"}:
            raise ConfigError("LINKGUARD_MODE deve ser local ou shared.")
        raw_port = env.get("LINKGUARD_PORT", "8787")
        if not re.fullmatch(r"[1-9][0-9]{0,4}", raw_port) or int(raw_port) > 65535:
            raise ConfigError("LINKGUARD_PORT inválida.")
        port = int(raw_port)
        raw_offline = env.get("LINKGUARD_OFFLINE", "true")
        if raw_offline not in {"true", "false"}:
            raise ConfigError("LINKGUARD_OFFLINE deve ser true ou false.")
        offline = raw_offline == "true"
        families = {"ipv4": frozenset({4}), "ipv6": frozenset({6}), "dual": frozenset({4, 6})}
        versions = families.get(env.get("LINKGUARD_CONNECTION_IP_FAMILIES", "dual"))
        if versions is None:
            raise ConfigError("LINKGUARD_CONNECTION_IP_FAMILIES deve ser ipv4, ipv6 ou dual.")
        if mode == "local":
            bind = env.get("LINKGUARD_BIND", "127.0.0.1")
            if bind not in LOCAL_BINDS or any(env.get(name) for name in SHARED_FIELDS):
                raise ConfigError("O modo local exige bind em loopback e configuração apenas local.")
            return cls(mode, bind, port, offline=offline, connection_ip_versions=versions)

        bind = env.get("LINKGUARD_BIND", "")
        if bind not in SHARED_BINDS:
            raise ConfigError("O modo compartilhado exige LINKGUARD_BIND explícito em loopback ou interface local.")
        origin = env.get("LINKGUARD_SHARED_ORIGIN", "")
        try:
            parts = urlsplit(normalize_url(origin))
        except PolicyError:
            raise ConfigError("LINKGUARD_SHARED_ORIGIN deve ser uma origem HTTPS canônica.") from None
        if parts.scheme != "https" or origin != f"https://{parts.netloc}":
            raise ConfigError("LINKGUARD_SHARED_ORIGIN deve ser uma origem HTTPS canônica.")
        peer = parse_peer(env.get("LINKGUARD_TRUSTED_PROXY"))
        if (
            peer is None or not peer.is_private or peer.is_unspecified
            or peer.is_multicast or peer.is_link_local
        ):
            raise ConfigError("LINKGUARD_TRUSTED_PROXY deve conter um único endereço IP privado ou loopback.")
        analysis = env.get("LINKGUARD_ANALYSIS_TOKEN", "")
        external = env.get("LINKGUARD_EXTERNAL_TOKEN", "")
        if not TOKEN_SYNTAX.fullmatch(analysis):
            raise ConfigError("LINKGUARD_ANALYSIS_TOKEN ausente ou inválido.")
        if external and (not TOKEN_SYNTAX.fullmatch(external) or secrets.compare_digest(analysis, external)):
            raise ConfigError("LINKGUARD_EXTERNAL_TOKEN inválido ou igual ao de análise.")
        return cls(mode, bind, port, origin, peer, analysis, external, offline=offline, connection_ip_versions=versions)

    def expected_origin(self, host: str) -> str | None:
        if self.mode == "shared":
            return self.origin if host == self.origin.removeprefix("https://") else None
        suffix = "" if self.port == 80 else f":{self.port}"
        local_hosts = {name + suffix for name in ("localhost", "127.0.0.1", "[::1]")}
        if self.port == 80:
            local_hosts.update(name + ":80" for name in ("localhost", "127.0.0.1", "[::1]"))
        return "http://" + host.removesuffix(":80") if host in local_hosts and self.port == 80 else (
            f"http://{host}" if host in local_hosts else None
        )

    def role(self, values: list[str]) -> str | None:
        if self.mode == "local":
            return "local"
        if len(values) != 1:
            return None
        scheme, _, token = values[0].partition(" ")
        if scheme.lower() != "bearer" or not TOKEN_SYNTAX.fullmatch(token):
            return None
        can_analyze = secrets.compare_digest(token, self.analysis_token)
        can_use_providers = secrets.compare_digest(token, self.external_token)
        if can_use_providers:
            return "external"
        return "analysis" if can_analyze else None


class Quota:
    def __init__(self, limits=None, *, clock=time.monotonic):
        self.clock = clock
        limits = LIMITS if limits is None else limits
        self.windows = {
            name: [(maximum, seconds, deque()) for maximum, seconds in rules]
            for name, rules in limits.items()
        }

    def consume(self, costs: dict[str, int]) -> int:
        """Reserve all requested budgets atomically. Return seconds to retry on denial."""
        now = self.clock()
        pending = []
        retry = 0
        for name, cost in costs.items():
            for maximum, seconds, events in self.windows.get(name, ()):
                while events and events[0] <= now - seconds:
                    events.popleft()
                excess = len(events) + cost - maximum
                if excess > 0:
                    wait = seconds if excess > len(events) else events[excess - 1] + seconds - now
                    retry = max(retry, max(1, math.ceil(wait)))
                pending.append((events, cost))
        if not retry:
            for events, cost in pending:
                events.extend([now] * cost)
        return retry


class SecurityGate:
    def __init__(self, app, *, settings: Settings, quota: Quota):
        self.app = app
        self.settings = settings
        self.quota = quota
        self.last_log = {}

    def record(self, event: str):
        # Callers supply fixed event identifiers. Never attach request or exception objects.
        now = time.monotonic()
        if now - self.last_log.get(event, -math.inf) >= 60:
            self.last_log[event] = now
            LOG.warning("event=%s", event)

    def failure(self, code: str, *, retry_after=None, allow=None, **details):
        self.record(code)
        status, message = ERRORS[code]
        headers = {}
        if status == 401:
            headers["WWW-Authenticate"] = 'Bearer realm="LinkGuard"'
        if retry_after is not None:
            headers["Retry-After"] = str(retry_after)
        if allow in {"GET", "POST"}:
            headers["Allow"] = allow
        return JSONResponse(
            {"ok": False, "code": code, "error": message, **details},
            status_code=status, headers=headers,
        )

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        index = scope["method"] == "GET" and scope["path"] == "/"
        nonce = secrets.token_urlsafe(24) if index else None
        started = False

        async def safe_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                script_style = f"'nonce-{nonce}'" if nonce else "'none'"
                csp = (
                    f"default-src 'none'; script-src {script_style}; style-src {script_style}; "
                    "connect-src 'self'; base-uri 'none'; object-src 'none'; "
                    "frame-ancestors 'none'; form-action 'none'"
                )
                security = {
                    b"content-security-policy": csp.encode("ascii"),
                    b"x-frame-options": b"DENY",
                    b"x-content-type-options": b"nosniff",
                    b"referrer-policy": b"no-referrer",
                    b"cache-control": b"no-store",
                }
                existing = [(key, value) for key, value in message.get("headers", ()) if key.lower() not in security]
                message = {**message, "headers": existing + list(security.items())}
            await send(message)

        try:
            headers = Headers(scope=scope)
            hosts = headers.getlist("host")
            expected = self.settings.expected_origin(hosts[0].lower()) if len(hosts) == 1 else None
            origin = headers.getlist("origin")
            fetch_site = headers.getlist("sec-fetch-site")
            direct = scope.get("client")
            peer = parse_peer(direct[0]) if direct else None
            api_post = scope["path"] == "/api/analyze" and scope["method"] == "POST"
            role = None
            error = None
            retry = None
            if expected is None:
                error = "invalid_host"
            elif self.settings.mode == "local" and (peer is None or not peer.is_loopback):
                error = "untrusted_peer"
            elif self.settings.mode == "shared" and (
                peer != self.settings.trusted_proxy or headers.getlist("x-forwarded-proto") != ["https"]
            ):
                error = "untrusted_peer"
            elif (origin and origin != [expected]) or (api_post and fetch_site and fetch_site != ["same-origin"]):
                error = "invalid_origin"
            elif api_post:
                role = self.settings.role(headers.getlist("authorization"))
                retry = self.quota.consume({"auth": 1} if role is None else {"api": 1})
                if retry:
                    error = "rate_limited"
                elif role is None:
                    error = "authentication_required"

            if error:
                await self.failure(error, retry_after=retry or None)(scope, receive, safe_send)
                return
            state = scope.setdefault("state", {})
            state.update(guard=self, access_role=role, csp_nonce=nonce)
            await self.app(scope, receive, safe_send)
        except Exception:
            if started:
                self.record("internal_error")
            else:
                await self.failure("internal_error")(scope, receive, safe_send)
