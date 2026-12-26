"""Dedicated HTTPS consent origin. The browser never receives a mandate."""

import asyncio
import ipaddress
import secrets

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response

from . import gateway, gateway_authority, main
from .security import Quota, SecurityGate


def operations_for(payload, session):
    ops = []
    if payload.inspect_active:
        ops.append(gateway.Operation(operation="expand_url", session=session, subject=payload.url,
                                     method=payload.inspect_method, query_origins=payload.query_origins,
                                     confirm_sensitive=payload.confirm_sensitive))
    initial_origin = main.display_origin(payload.url)
    for enabled, operation, scope in (
        (payload.lookup_rdap, "rdap_lookup", payload.rdap_target),
        (payload.lookup_virustotal, "vt_history", payload.reputation_target),
        (payload.lookup_urlscan, "urlscan_history", payload.reputation_target),
    ):
        if enabled and (scope == "initial" or payload.inspect_active):
            ops.append(gateway.Operation(operation=operation, session=session, subject=initial_origin, scope=scope,
                                         source_digest=gateway.source_digest(payload.url) if scope == "final" else ""))
    return ops


def create_authority(settings, *, backend_socket, backend_host, key_config, ready):
    if settings.mode != "shared" or not settings.origin or settings.trusted_proxy != ipaddress.ip_address("127.0.0.1"):
        raise ValueError("Dedicated HTTPS authority configuration required.")
    web = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    web.state.egress_check = ready
    web.state.laboratory_gateway = None
    web.state.web_authority = True
    web.add_middleware(SecurityGate, settings=settings, quota=Quota())
    web.add_api_route("/", main.index, methods=["GET"], response_class=HTMLResponse)
    web.add_api_route("/health", main.health, methods=["GET"])

    @web.post("/api/analyze", response_model=None)
    async def consent(request: Request):
        guard = request.state.guard
        if request.headers.getlist("origin") != [settings.origin]:
            return guard.failure("invalid_origin")
        media = request.headers.getlist("content-type")
        if (len(media) != 1 or media[0].partition(";")[0].strip().lower() != "application/json"
                or request.headers.getlist("content-encoding") not in ([], ["identity"])):
            return guard.failure("unsupported_media_type")
        try:
            body = bytearray()
            async with asyncio.timeout(2):
                async for chunk in request.stream():
                    if len(body) + len(chunk) > main.MAX_REQUEST_BYTES:
                        return guard.failure("request_too_large")
                    body.extend(chunk)
            payload = main.parse_analysis(body)
            if payload.gateway_consent is not None:
                return guard.failure("invalid_input")
            if request.state.access_role != "external" and (
                payload.lookup_rdap or payload.lookup_virustotal or payload.lookup_urlscan
                or payload.submit_virustotal or payload.submit_urlscan
            ):
                return guard.failure("operation_forbidden")
            main.normalize_analysis(payload)
            if not settings.offline and await ready():
                ops = operations_for(payload, secrets.token_hex(16))
                if ops:
                    payload.gateway_consent = gateway_authority.authorize(
                        ops, key_config(), lambda reviewed: bool(reviewed), observed_terminal=True)
        except TimeoutError:
            return guard.failure("deadline")
        except (ValueError, KeyError, OSError):
            return guard.failure("invalid_input")

        async def forward():
            transport = httpx.AsyncHTTPTransport(uds=str(backend_socket), trust_env=False)
            async with httpx.AsyncClient(transport=transport, trust_env=False, timeout=14) as client:
                async with client.stream("POST", f"http://{backend_host}/api/analyze",
                                         json=payload.model_dump(mode="json")) as reply:
                    if reply.headers.get("content-type", "").partition(";")[0] != "application/json":
                        return guard.failure("internal_error")
                    content = bytearray()
                    async for data in reply.aiter_raw():
                        if len(content) + len(data) > 128 * 1024:
                            return guard.failure("internal_error")
                        content.extend(data)
                    return Response(bytes(content), status_code=reply.status_code, media_type="application/json")

        async def disconnected():
            while (await request.receive())["type"] != "http.disconnect":
                pass

        work, watch = asyncio.create_task(forward()), asyncio.create_task(disconnected())
        try:
            async with asyncio.timeout(14):
                done, _ = await asyncio.wait((work, watch), return_when=asyncio.FIRST_COMPLETED)
                if work in done:
                    return work.result()
                watch.result()
                return guard.failure("client_disconnected")
        except TimeoutError:
            return guard.failure("deadline")
        except (httpx.HTTPError, OSError):
            return guard.failure("internal_error")
        finally:
            for task in (work, watch):
                task.cancel()
            await asyncio.gather(work, watch, return_exceptions=True)

    async def direct_tls(scope, receive, send):
        if scope.get("type") == "http":
            client = scope.get("client")
            if scope.get("scheme") != "https" or (client is not None and client[0] not in {"127.0.0.1", "::1"}):
                await Response(status_code=403)(scope, receive, send)
                return
            headers = [(k, v) for k, v in scope["headers"] if k != b"x-forwarded-proto"]
            scope = {**scope, "client": ("127.0.0.1", 0), "headers": [*headers, (b"x-forwarded-proto", b"https")]}
        await web(scope, receive, send)

    return direct_tls
