"""One-use HTTPS scope for the authorized example.com and redirect acceptance."""

import asyncio
import base64
from contextlib import asynccontextmanager
import json
import sys
from datetime import datetime, timezone

from app import gateway_runtime, gateway_web, main, network, providers, rdap
from app.security import Settings
from app.serve import BACKEND_SOCKET, configure_logging


ORIGIN = "https://example.com/"
REDIRECT = "https://httpbingo.org/relative-redirect/1"
RDAP = "https://rdap.verisign.com/com/v1/domain/example.com"
ID = base64.urlsafe_b64encode(ORIGIN.encode("ascii")).decode("ascii").rstrip("=")


def operation_label(method, url, options):
    if method != "GET" or url.scheme != "https" or url.port is not None or url.userinfo or url.query:
        return None
    exact = {
        REDIRECT: "redirect",
        "https://httpbingo.org/get": "terminal",
        RDAP: "rdap",
        f"{providers.VT_URLS}/{ID}": "vt",
    }
    if str(url) in exact:
        return exact[str(url)] if "params" not in options else None
    if str(url) == f"{providers.URLSCAN}/search/":
        if options.get("params") == {"q": f'task.url.keyword:"{ORIGIN}"', "size": 3}:
            return "urlscan_search"
    if url.host == "urlscan.io" and url.path.startswith("/api/v1/result/") and url.path.endswith("/"):
        if providers.SCAN_ID.fullmatch(url.path.removeprefix("/api/v1/result/").removesuffix("/")):
            return "urlscan_result" if "params" not in options else None
    return None


def configure_scope(config):
    approved = {host: [str(network.approved_ip(ip)) for ip in addresses]
                for host, addresses in config["addresses"].items()}

    async def resolve(host, port):
        if port not in (443, 80) or host not in approved:
            raise network.PolicyError("Destination outside the acceptance scope.")
        return approved[host]

    network.resolve_addresses = resolve
    allowed = set(config["operations"])
    consumed = set()
    transport = network.public_response

    @asynccontextmanager
    async def scoped(method, url, **options):
        operation = operation_label(method, url, options)
        if operation not in allowed or operation in consumed:
            raise network.PolicyError("Operation outside the one-use acceptance scope.")
        if operation == "terminal" and "redirect" not in consumed:
            raise network.PolicyError("Missing first hop.")
        if operation == "urlscan_result" and "urlscan_search" not in consumed:
            raise network.PolicyError("Missing search.")
        consumed.add(operation)
        print(json.dumps({"operation": operation, "state": "attempted"}), flush=True)
        async with transport(method, url, **options) as response:
            print(json.dumps({"operation": operation, "http": response.status_code}), flush=True)
            yield response

    network.public_response = providers.public_response = rdap.public_response = scoped
    if "rdap" in allowed:
        endpoints = rdap.endpoints("example.com", datetime.now(timezone.utc))
        if not endpoints or str(endpoints[0]) != RDAP:
            raise RuntimeError("The pinned bootstrap does not authorize the expected RDAP endpoint.")
        # This role also resolves the configured RDAP authority through the fixed resolver table.


async def ready():
    return True


def entry(role, config):
    configure_logging()
    settings = Settings.from_env()
    if role in {"navigation", "history"}:
        configure_scope(config)
        asyncio.run(gateway_runtime.run_worker(role, settings, ready))
    elif role == "backend":
        application = main.create_app(settings, egress_check=ready, laboratory_gateway=gateway_runtime.client())

        async def local(scope, receive, send):
            if scope["type"] == "http" and scope.get("client") is None:
                scope = {**scope, "client": ("127.0.0.1", 0)}
            await application(scope, receive, send)

        gateway_runtime.run_http(local, BACKEND_SOCKET)
    elif role == "authority":
        app = gateway_web.create_authority(settings, backend_socket=BACKEND_SOCKET, backend_host="127.0.0.1:18787",
                                           key_config=gateway_runtime.authority_keys, ready=ready)
        gateway_runtime.run_http(app, "/run/linkguard-consent/web.sock", ssl_certfile="/run/linkguard-tls/cert.pem",
                                 ssl_keyfile="/run/linkguard-tls/key.pem")


if __name__ == "__main__":
    entry(sys.argv[1], json.load(sys.stdin))
