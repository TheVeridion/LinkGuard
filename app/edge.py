"""Small ingress relay. Its only upstream is the backend's Unix socket."""

import asyncio
import logging
import os
import re
import ssl
from collections import Counter

import httpx
import uvicorn
from starlette.responses import JSONResponse, Response

from .serve import BACKEND_SOCKET, configure_logging


EDGE_PORT = 8080
MAX_HEADER_BYTES = 16 * 1024
MAX_HEADERS = 64
MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 128 * 1024
EDGE_TIMEOUT = 15
ROUTES = {"/": "GET", "/health": "GET", "/api/analyze": "POST"}
REQUEST_HEADERS = {
    b"host", b"origin", b"sec-fetch-site", b"authorization", b"content-type", b"content-encoding",
}
RESPONSE_HEADERS = {
    "content-type", "content-security-policy", "x-frame-options", "x-content-type-options",
    "referrer-policy", "cache-control", "retry-after", "allow", "www-authenticate",
}
ERRORS = {
    "invalid_host": (400, "Host não autorizado."),
    "invalid_length": (400, "Tamanho do corpo inválido."),
    "ambiguous_headers": (400, "Cabeçalhos ambíguos."),
    "invalid_transport": (403, "Transporte não autorizado."),
    "not_found": (404, "Recurso não encontrado."),
    "method_not_allowed": (405, "Método não permitido."),
    "request_too_large": (413, "Corpo da requisição acima do limite."),
    "headers_too_large": (431, "Cabeçalhos acima do limite."),
    "upstream_unavailable": (502, "Analisador indisponível."),
    "deadline": (504, "A requisição atingiu o limite de tempo."),
}


def error(code, allow=None):
    status, message = ERRORS[code]
    headers = {
        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
    }
    if allow:
        headers["Allow"] = allow
    return JSONResponse({"ok": False, "code": code, "error": message}, status_code=status, headers=headers)


async def relay(scope, receive, mode):
    headers = scope["headers"]
    if len(headers) > MAX_HEADERS or sum(len(name) + len(value) + 4 for name, value in headers) > MAX_HEADER_BYTES:
        return error("headers_too_large")
    counts = Counter(name for name, _ in headers)
    if counts[b"host"] != 1:
        return error("invalid_host")
    framing = REQUEST_HEADERS | {b"content-length", b"transfer-encoding"}
    if any(counts[name] > 1 for name in framing) or counts[b"content-length"] and counts[b"transfer-encoding"]:
        return error("ambiguous_headers")
    transfer = [value.lower() for name, value in headers if name == b"transfer-encoding"]
    if transfer and transfer != [b"chunked"]:
        return error("ambiguous_headers")

    path, method = scope["path"], scope["method"]
    allowed = ROUTES.get(path)
    if allowed is None:
        return error("not_found")
    if method != allowed:
        return error("method_not_allowed", allowed)

    outgoing = [(name, value) for name, value in headers if name in REQUEST_HEADERS]
    if mode == "native-tls":
        if scope["scheme"] != "https":
            return error("invalid_transport")
        outgoing.append((b"x-forwarded-proto", b"https"))
    elif mode == "trusted-terminator":
        if [value for name, value in headers if name == b"x-forwarded-proto"] != [b"https"]:
            return error("invalid_transport")
        outgoing.append((b"x-forwarded-proto", b"https"))
    elif mode != "local":
        return error("invalid_transport")

    declared = next((value for name, value in headers if name == b"content-length"), None)
    if declared is not None:
        if not re.fullmatch(rb"[0-9]{1,10}", declared):
            return error("invalid_length")
        if int(declared) > MAX_REQUEST_BYTES:
            return error("request_too_large")

    data = bytearray()
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            return None
        chunk = message.get("body", b"")
        if len(chunk) > MAX_REQUEST_BYTES - len(data):
            return error("request_too_large")
        data.extend(chunk)
        if not message.get("more_body"):
            break

    outgoing.append((b"accept-encoding", b"identity"))
    work = asyncio.create_task(forward(method, path, outgoing, bytes(data)))

    async def watch_disconnect():
        while (await receive())["type"] != "http.disconnect":
            pass

    watcher = asyncio.create_task(watch_disconnect())
    try:
        completed, _ = await asyncio.wait((work, watcher), return_when=asyncio.FIRST_COMPLETED)
        if watcher in completed:
            watcher.result()
            return None
        return work.result()
    finally:
        for task in (work, watcher):
            task.cancel()
        await asyncio.gather(work, watcher, return_exceptions=True)


async def forward(method, path, outgoing, body_data):
    transport = httpx.AsyncHTTPTransport(uds=BACKEND_SOCKET, trust_env=False)
    async with httpx.AsyncClient(transport=transport, trust_env=False, timeout=EDGE_TIMEOUT) as client:
        async with client.stream(method, "http://linkguard.internal" + path, headers=outgoing, content=body_data) as response:
            if response.headers.get("content-encoding", "identity") != "identity":
                return error("upstream_unavailable")
            body = bytearray()
            async for chunk in response.aiter_raw():
                if len(chunk) > MAX_RESPONSE_BYTES - len(body):
                    return error("upstream_unavailable")
                body.extend(chunk)
            forwarded = {name: response.headers[name] for name in RESPONSE_HEADERS if name in response.headers}
            return Response(bytes(body), status_code=response.status_code, headers=forwarded)


def create_edge(mode):
    async def application(scope, receive, send):
        if scope["type"] != "http":
            return
        try:
            async with asyncio.timeout(EDGE_TIMEOUT):
                response = await relay(scope, receive, mode)
        except TimeoutError:
            response = error("deadline")
        except httpx.HTTPError:
            response = error("upstream_unavailable")
        if response is not None:
            await response(scope, receive, send)
    return application


def main():
    configure_logging()
    mode = os.environ.get("LINKGUARD_EDGE_TRANSPORT", "local")
    if mode not in {"local", "native-tls", "trusted-terminator"} or (
        mode == "trusted-terminator" and os.environ.get("LINKGUARD_TRUST_LOCAL_TERMINATOR") != "true"
    ):
        logging.getLogger("linkguard").error("event=invalid_edge_configuration")
        return 2
    tls = {}
    if mode == "native-tls":
        tls = {
            "ssl_certfile": "/run/linkguard-tls/cert.pem",
            "ssl_keyfile": "/run/linkguard-tls/key.pem",
            "ssl_version": ssl.PROTOCOL_TLS_SERVER,
        }
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(tls["ssl_certfile"], tls["ssl_keyfile"])
        except (OSError, ValueError):
            logging.getLogger("linkguard").error("event=invalid_edge_certificate")
            return 2
    uvicorn.run(
        create_edge(mode), host="0.0.0.0", port=EDGE_PORT, workers=1, http="h11",
        proxy_headers=False, access_log=False, server_header=False, log_level="warning", lifespan="off",
        ws="none", limit_concurrency=16, backlog=64, timeout_keep_alive=3,
        timeout_graceful_shutdown=5, h11_max_incomplete_event_size=MAX_HEADER_BYTES, **tls,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
