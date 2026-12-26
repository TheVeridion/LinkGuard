"""Restricted Unix-socket transport for the controlled LinkGuard profile."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import asdict
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import struct
import time
from typing import Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, model_validator

from . import network, providers, rdap
from .security import Quota


OperationName = Literal["expand_url", "rdap_lookup", "vt_history", "urlscan_history"]
NAVIGATION = {"expand_url", "rdap_lookup"}
HISTORY = {"vt_history": "virustotal", "urlscan_history": "urlscan"}
COSTS = {
    "expand_url": {"active": 1, "active_egress": network.MAX_REDIRECTS + 1},
    "rdap_lookup": {"rdap_lookup": 1},
    "vt_history": {"vt_lookup": 1, "vt_total": 1},
    "urlscan_history": {"urlscan_lookup": 2},
}
TOKEN = re.compile(r"[a-f0-9]{32}\.[0-9]{1,12}\.[a-f0-9]{32}\.[a-f0-9]{64}", re.ASCII)
TTL = 120
REQUEST_BYTES = 16 * 1024
RESPONSE_BYTES = 64 * 1024
MAX_REDEEMED = 4096
WORKER_CAPACITY = 4
RESULT_MARGIN = 0.2


class Operation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    operation: OperationName
    session: str = Field(pattern=r"^[a-f0-9]{32}$")
    subject: str = Field(max_length=network.MAX_URL_LENGTH)
    scope: Literal["initial", "final"] = "initial"
    source_digest: str = Field(default="", pattern=r"^(?:[a-f0-9]{64})?$")
    budget_ms: int = Field(default=8000, ge=1, le=8000)
    method: Literal["HEAD", "GET"] = "HEAD"
    query_origins: list[str] = Field(default_factory=list, max_length=6)
    confirm_sensitive: bool = False

    @model_validator(mode="after")
    def check_scope(self):
        normalized = network.normalize_url(self.subject)
        if (self.scope == "final") != bool(self.source_digest):
            raise ValueError("Invalid source scope.")
        if self.operation == "expand_url":
            if self.scope != "initial" or self.subject != normalized:
                raise ValueError("Invalid expansion object.")
            if (self.method == "GET" or self.query_origins) and not self.confirm_sensitive:
                raise ValueError("Sensitive options require confirmation.")
            for origin in self.query_origins:
                url = httpx.URL(network.normalize_url(origin))
                if origin != network.url_origin(url) or url.scheme != "https" or url.port not in (None, 443):
                    raise ValueError("Invalid query origin.")
        elif (self.subject != network.url_origin(httpx.URL(normalized)) or self.query_origins
              or self.method != "HEAD" or self.confirm_sensitive):
            raise ValueError("Provider operations take a canonical origin.")
        return self


class Consent(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    session: str = Field(pattern=r"^[a-f0-9]{32}$")
    mandates: dict[OperationName, str] = Field(max_length=4)

    @model_validator(mode="after")
    def check_tokens(self):
        if any(not TOKEN.fullmatch(token) for token in self.mandates.values()):
            raise ValueError("Invalid mandate encoding.")
        return self


class Envelope(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    version: Literal[1]
    operation: Operation
    mandate: str = Field(max_length=150)
    receipt: str = Field(default="", max_length=85)


class ObservedHop(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    url: str = Field(max_length=network.MAX_URL_LENGTH)
    status_code: int = Field(ge=100, le=599)
    location: str | None = Field(max_length=network.MAX_URL_LENGTH)
    query_omitted: bool

    @model_validator(mode="after")
    def checked_urls(self):
        if self.url != network.normalize_url(self.url) or (
            self.location is not None and self.location != network.normalize_url(self.location)
        ):
            raise ValueError("Invalid observed URL.")
        return self


def encode(value) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def signature(key: bytes, purpose: str, *claims) -> str:
    return hmac.new(key, encode([purpose, *claims]), "sha256").hexdigest()


def mandate_signature(key, prefix, operation, *, observed=False):
    claims = operation.model_dump(mode="json", exclude={"subject"} if observed else None)
    purpose = "observed-terminal-mandate-v1" if observed else "mandate-v1"
    return signature(key, purpose, prefix, claims)


def issue(key: bytes, generation: str, operation: Operation, *, observed=False) -> str:
    """Run only in the authority context after confirmation of the exact operation."""
    prefix = f"{generation}.{int(time.time()) + TTL}.{secrets.token_hex(16)}"
    if observed and operation.scope != "final":
        raise ValueError("A terminal mandate requires final scope.")
    return f"{prefix}.{mandate_signature(key, prefix, operation, observed=observed)}"


def source_digest(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def terminal_receipt(key: bytes, session: str, initial: str, terminal: str) -> str:
    expiry = int(time.time()) + TTL
    origin = network.url_origin(httpx.URL(terminal))
    return f"{expiry}.{signature(key, 'terminal-v1', session, source_digest(initial), origin, expiry)}"


def confirmed_terminal(key: bytes, operation: Operation, receipt: str, now: int) -> bool:
    if not re.fullmatch(r"[0-9]{1,12}\.[a-f0-9]{64}", receipt, re.ASCII):
        return False
    stamp, mac = receipt.split(".")
    expiry = int(stamp)
    expected = signature(key, "terminal-v1", operation.session, operation.source_digest, operation.subject, expiry)
    return 0 < expiry - now <= TTL and hmac.compare_digest(mac, expected)


async def read_frame(reader: asyncio.StreamReader, maximum: int) -> dict:
    length, = struct.unpack("!I", await reader.readexactly(4))
    if not 0 < length <= maximum:
        raise ValueError("Invalid frame length.")
    value = json.loads((await reader.readexactly(length)).decode("utf-8"), object_pairs_hook=providers.unique_object,
                       parse_constant=providers.reject_constant)
    if not isinstance(value, dict):
        raise ValueError("Expected an object.")
    return value


async def send_frame(writer: asyncio.StreamWriter, value: dict, maximum: int) -> None:
    data = encode(value)
    if len(data) > maximum:
        raise ValueError("Frame exceeds budget.")
    writer.write(struct.pack("!I", len(data)) + data)
    await writer.drain()


def peer_uid(writer: asyncio.StreamWriter) -> int:
    sock = writer.get_extra_info("socket")
    _, uid, _ = struct.unpack("iII", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    return uid


class Worker:
    def __init__(self, role: Literal["navigation", "history"], mandate_key: bytes, receipt_key: bytes,
                 backend_uid: int, egress_check, *, connection_ip_versions=frozenset({4, 6})):
        if (role not in {"navigation", "history"} or not callable(egress_check)
                or len(mandate_key) < 32 or len(receipt_key) < 32 or mandate_key == receipt_key):
            raise ValueError("Independent gateway identity, keys and network policy required.")
        self.operations = NAVIGATION if role == "navigation" else HISTORY
        self.key = mandate_key
        self.receipt_key = receipt_key
        self.generation = secrets.token_hex(16)
        self.backend_uid = backend_uid
        self.egress_check = egress_check
        self.versions = connection_ip_versions
        self.used: dict[str, int] = {}
        self.last_wall = int(time.time())
        self.quota = Quota()
        self.slots = asyncio.Semaphore(WORKER_CAPACITY)
        self.connections: set[asyncio.Task] = set()

    def wall_time(self) -> int:
        self.last_wall = max(self.last_wall, int(time.time()))
        return self.last_wall

    def redeem(self, operation: Operation, token: str, *, observed=False) -> bool:
        if not TOKEN.fullmatch(token) or operation.operation not in self.operations:
            return False
        generation, stamp, nonce, mac = token.split(".")
        now = self.wall_time()
        expiry = int(stamp)
        if generation != self.generation or not 0 < expiry - now <= TTL:
            return False
        prefix = token.rsplit(".", 1)[0]
        exact = mandate_signature(self.key, prefix, operation)
        if not (hmac.compare_digest(mac, exact) or (
            observed and hmac.compare_digest(mac, mandate_signature(self.key, prefix, operation, observed=True))
        )):
            return False
        self.used = {key: end for key, end in self.used.items() if end > now}
        if nonce in self.used or len(self.used) >= MAX_REDEEMED:
            return False
        # No await between check and consumption. Each worker has one event loop.
        self.used[nonce] = expiry
        return True

    async def execute(self, op: Operation, writer: asyncio.StreamWriter) -> dict:
        if op.operation == "expand_url":
            async def observed(hop):
                await send_frame(writer, {"type": "hop", "value": asdict(hop)}, RESPONSE_BYTES)

            result = await network.inspect_redirects(
                op.subject, method=op.method, query_origins=tuple(op.query_origins),
                confirm_sensitive=op.confirm_sensitive, on_hop=observed,
            )
            data = {"status": result.status, "terminal": result.terminal,
                    "reason": result.reason, "query_omitted": result.query_omitted}
            if result.status == "completed" and result.terminal is not None:
                data["receipt"] = terminal_receipt(self.receipt_key, op.session, op.subject, result.terminal)
            return data
        if op.operation == "rdap_lookup":
            return await rdap.lookup_rdap(httpx.URL(op.subject).host)
        coverage = {"lookup": providers.state("pending"), "submission": providers.state("not_requested")}
        await providers.analyze_provider(HISTORY[op.operation], httpx.URL(op.subject), coverage)
        return coverage["lookup"]

    async def serve_request(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> dict:
        async with asyncio.timeout(0.75):
            raw = await read_frame(reader, REQUEST_BYTES)
            if type(raw.get("version")) is not int:
                raise ValueError("Invalid protocol version.")
            frame = Envelope.model_validate(raw)
        op = frame.operation
        observed = op.scope == "final" and confirmed_terminal(self.receipt_key, op, frame.receipt, self.wall_time())
        if (op.scope == "final" and not observed) or not self.redeem(op, frame.mandate, observed=observed):
            return providers.state("blocked", reason="consent")
        async with asyncio.timeout(op.budget_ms / 1000) as deadline:
            if not await self.egress_check():
                return providers.state("unavailable", reason="egress_policy")
            if op.operation in HISTORY:
                provider = HISTORY[op.operation]
                problem = providers.lookup_blocker(provider, providers.provider_available(provider))
                if problem:
                    return problem
            if self.quota.consume(COSTS[op.operation]):
                return providers.state("unavailable", reason="rate_limited")
            proof = network.EGRESS_CHECK.set(self.egress_check)
            budget = network.ANALYSIS_DEADLINE.set(deadline.when())
            versions = network.CONNECTION_IP_VERSIONS.set(self.versions)
            work = asyncio.create_task(self.execute(op, writer))
            disconnected = asyncio.create_task(reader.read(1))
            try:
                done, _ = await asyncio.wait((work, disconnected), return_when=asyncio.FIRST_COMPLETED)
                if disconnected in done:
                    raise ConnectionError("IPC request closed.")
                return work.result()
            finally:
                work.cancel()
                disconnected.cancel()
                await asyncio.gather(work, disconnected, return_exceptions=True)
                network.CONNECTION_IP_VERSIONS.reset(versions)
                network.ANALYSIS_DEADLINE.reset(budget)
                network.EGRESS_CHECK.reset(proof)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        if self.slots.locked():
            writer.close()
            return
        task = asyncio.current_task()
        self.connections.add(task)
        try:
            async with self.slots:
                if peer_uid(writer) != self.backend_uid:
                    return
                try:
                    result = await self.serve_request(reader, writer)
                except TimeoutError:
                    result = providers.state("unavailable", reason="deadline")
                except (OSError, asyncio.IncompleteReadError):
                    return
                except (ValueError, RecursionError):
                    result = providers.state("blocked", reason="invalid_ipc")
                except Exception:
                    result = providers.state("unavailable", reason="gateway")
                async with asyncio.timeout(0.5):
                    await send_frame(writer, {"type": "result", "value": result}, RESPONSE_BYTES)
        except (OSError, TimeoutError):
            pass
        finally:
            writer.close()
            self.connections.discard(task)

    @asynccontextmanager
    async def listen(self, path: Path):
        path = Path(path)
        parent = path.parent.lstat()
        if (path.parent.resolve() != path.parent or not stat.S_ISDIR(parent.st_mode)
                or parent.st_uid != os.geteuid() or parent.st_mode & 0o027):
            raise OSError("Protected gateway directory required.")
        try:
            old = path.lstat()
        except FileNotFoundError:
            old = None
        if old is not None:
            if not stat.S_ISSOCK(old.st_mode) or old.st_uid != os.geteuid():
                raise OSError("Unexpected gateway socket path.")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.15)
                try:
                    probe.connect(str(path))
                except OSError as error:
                    if error.errno != errno.ECONNREFUSED or path.lstat().st_ino != old.st_ino:
                        raise
                else:
                    raise OSError("Gateway socket is already in use.")
            path.unlink()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            mask = os.umask(0o117)
            try:
                listener.bind(str(path))
            finally:
                os.umask(mask)
            inode = path.lstat().st_ino
            try:
                server = await asyncio.start_unix_server(self.handle, sock=listener, backlog=8)
                try:
                    yield
                finally:
                    server.close()
                    connections = tuple(self.connections)
                    for task in connections:
                        task.cancel()
                    await asyncio.gather(*connections, return_exceptions=True)
                    await server.wait_closed()
            finally:
                try:
                    if path.lstat().st_ino == inode:
                        path.unlink(missing_ok=True)
                except FileNotFoundError:
                    pass


class Client:
    def __init__(self, navigation_path: Path, history_path: Path, navigation_uid: int, history_uid: int):
        self.navigation = navigation_path, navigation_uid
        self.history = history_path, history_uid
        # Each admitted analysis can request two histories. Wait on the backend
        # before opening IPC, within the original deadline and without retrying.
        self.navigation_slots = asyncio.Semaphore(WORKER_CAPACITY)
        self.history_slots = asyncio.Semaphore(WORKER_CAPACITY)

    async def call(self, operation: Operation, mandate: str, *, receipt="", hops: list[network.Hop] | None = None) -> dict:
        if not mandate:
            return providers.state("blocked", reason="consent")
        navigation = operation.operation in NAVIGATION
        path, uid = self.navigation if navigation else self.history
        slots = self.navigation_slots if navigation else self.history_slots
        try:
            async with asyncio.timeout((operation.budget_ms / 1000) + 0.5), slots:
                reader, writer = await asyncio.open_unix_connection(path)
                try:
                    if peer_uid(writer) != uid:
                        return providers.state("blocked", reason="ipc_peer")
                    envelope = Envelope(version=1, operation=operation, mandate=mandate, receipt=receipt)
                    await send_frame(writer, envelope.model_dump(mode="json"), REQUEST_BYTES)
                    for _ in range(network.MAX_REDIRECTS + 2):
                        frame = await read_frame(reader, RESPONSE_BYTES)
                        value = frame.get("value")
                        if not isinstance(value, dict):
                            break
                        if frame.get("type") == "result" and isinstance(value.get("status"), str):
                            return value
                        if frame.get("type") != "hop" or hops is None or len(hops) > network.MAX_REDIRECTS:
                            break
                        hops.append(network.Hop(**ObservedHop.model_validate(value).model_dump()))
                finally:
                    writer.close()
        except (TimeoutError, OSError, asyncio.IncompleteReadError, ValueError, RecursionError, TypeError):
            pass
        return providers.state("unavailable", reason="gateway")


class Analysis:
    """Bind requests in one backend analysis to its consent and terminal receipt."""

    def __init__(self, client: Client, initial: str, consent: Consent | None):
        self.client = client
        self.initial = initial
        self.consent = consent
        self.receipt = ""

    async def request(self, operation: OperationName, subject: str, *, scope="initial", hops=None, **options) -> dict:
        if self.consent is None:
            return providers.state("blocked", reason="consent")
        op = Operation(operation=operation, session=self.consent.session, subject=subject, scope=scope,
                       source_digest=source_digest(self.initial) if scope == "final" else "", **options)
        mandate = self.consent.mandates.get(operation, "")
        deadline = network.ANALYSIS_DEADLINE.get()
        if operation == "expand_url" or deadline is None:
            return await self.client.call(op, mandate, receipt=self.receipt, hops=hops)
        # A slow history or registry must leave time to return other evidence.
        stop = deadline - RESULT_MARGIN
        if asyncio.get_running_loop().time() < stop:
            try:
                async with asyncio.timeout_at(stop):
                    return await self.client.call(op, mandate, receipt=self.receipt, hops=hops)
            except TimeoutError:
                pass
        return providers.state("unavailable", "A consulta atingiu o limite de tempo.", reason="deadline")

    async def expand(self, hops: list[network.Hop], **options) -> network.Inspection:
        response = await self.request("expand_url", self.initial, hops=hops, **options)
        completed = (response["status"] == "completed" and hops and 200 <= hops[-1].status_code < 300
                     and response.get("terminal") == hops[-1].url)
        terminal = hops[-1].url if completed else None
        if terminal:
            self.receipt = response.get("receipt", "")
        status = ("completed" if terminal else "partial" if hops else
                  "unavailable" if response["status"] == "completed" else response["status"])
        return network.Inspection(status, terminal, tuple(hops), response.get("reason"),
                                  response.get("query_omitted", False) or any(hop.query_omitted for hop in hops))
