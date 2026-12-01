import asyncio
import base64
import ipaddress
import json
import shutil
import ssl
import subprocess
import threading
import time
from contextlib import asynccontextmanager

import httpx
import pytest

from app import main


def run(coro):
    return asyncio.run(coro)


async def api(payload):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
        return await client.post("/api/analyze", json=payload)


def test_passive_is_the_default_and_reports_inconclusive(monkeypatch):
    async def no_network(*args, **kwargs):
        pytest.fail("A análise passiva tentou usar a rede")

    monkeypatch.setattr(main, "resolve_redirects", no_network)
    response = run(api({"url": "example.test/account?token=SINTETICO"}))
    assert response.status_code == 200
    body = response.json()
    assert body["coverage"]["passive"]["status"] == "completed"
    assert body["coverage"]["active"]["status"] == "not_requested"
    assert body["coverage"]["virustotal"]["lookup"]["status"] == "not_requested"
    assert body["coverage"]["urlscan"]["submission"]["status"] == "not_requested"
    assert body["verdict"]["level"] == "INCONCLUSIVO"
    assert "SINTETICO" not in response.text


@pytest.mark.parametrize("address", [
    "127.0.0.1", "100.64.0.1", "192.0.2.1", "224.0.0.1", "::1",
    "::ffff:192.0.2.1", "64:ff9b::", "2002::1", "3fff::1", "ff02::1",
])
def test_special_addresses_are_not_public(address):
    from app import network

    with pytest.raises(network.PolicyError):
        network.approved_ip(address)


def test_ipv6_is_kept_in_brackets_and_ports_are_validated():
    assert main.normalize_url("https://[2606:4700::1111]:443/a") == "https://[2606:4700::1111]/a"
    with pytest.raises(ValueError):
        main.normalize_url("https://example.test:0/")


@pytest.mark.parametrize("url", [
    "http://example.test/", "https://example.test:8443/", "https://[::1]/",
    "https://host.local/", "https://host.invalid/", "https://host.internal/", "https://host.ts.net/",
])
def test_active_policy_denies_destinations_without_network(url, monkeypatch):
    from app import network

    async def no_dns(*args, **kwargs):
        pytest.fail("Destino proibido chegou à resolução DNS")

    monkeypatch.setattr(network, "resolve_addresses", no_dns)
    with pytest.raises(network.PolicyError):
        run(network.resolve_redirects(url))


def test_active_connects_to_approved_numeric_ip_with_original_authority(monkeypatch):
    from app import network

    async def approved(host, port):
        assert (host, port) == ("site.example.org", 443)
        return [ipaddress.ip_address("2606:4700::1111")]

    original_client = httpx.AsyncClient
    requests = []

    def respond(request):
        requests.append(request)
        return httpx.Response(200)

    def client(**kwargs):
        assert kwargs["trust_env"] is False
        return original_client(transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(network, "resolve_addresses", approved)
    monkeypatch.setattr(network.httpx, "AsyncClient", client)
    final, hops = run(network.resolve_redirects("https://site.example.org/a?token=SINTETICO"))
    assert final == "https://site.example.org/a"
    assert len(hops) == len(requests) == 1
    request = requests[0]
    assert request.method == "HEAD"
    assert str(request.url) == "https://[2606:4700::1111]/a"
    assert request.headers["host"] == "site.example.org"
    assert request.extensions["sni_hostname"] == "site.example.org"


def test_active_reapplies_policy_before_the_next_hop(monkeypatch):
    from app import network

    visited = []

    @asynccontextmanager
    async def respond(method, url, **kwargs):
        visited.append(str(url))
        yield httpx.Response(302, headers={"location": "http://other.example.org/route"})

    monkeypatch.setattr(network, "public_response", respond)
    with pytest.raises(network.PolicyError):
        run(network.resolve_redirects("https://site.example.org/start"))
    assert visited == ["https://site.example.org/start"]


def test_approved_redirect_uses_a_new_pinned_connection(monkeypatch):
    from app import network

    pins = {
        "site.example.org": "93.184.216.34",
        "other.example.org": "2606:4700::1111",
    }
    resolutions, requests = [], []

    async def approved(host, port):
        resolutions.append((host, port))
        return [pins[host]]

    def respond(request):
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(302, headers={"location": "https://other.example.org/end?id=SINTETICO"})
        return httpx.Response(200)

    original_client = httpx.AsyncClient
    monkeypatch.setattr(network, "resolve_addresses", approved)
    monkeypatch.setattr(
        network.httpx, "AsyncClient",
        lambda **kwargs: original_client(transport=httpx.MockTransport(respond), **kwargs),
    )
    final, hops = run(network.resolve_redirects("https://site.example.org/start"))
    assert final == "https://other.example.org/end"
    assert [hop.status_code for hop in hops] == [302, 200]
    assert hops[0].location == final
    assert resolutions == [("site.example.org", 443), ("other.example.org", 443)]
    assert [str(request.url) for request in requests] == [
        "https://93.184.216.34/start", "https://[2606:4700::1111]/end",
    ]
    assert [request.headers["host"] for request in requests] == ["site.example.org", "other.example.org"]


def test_streamed_input_stops_reading_at_the_limit(monkeypatch):
    monkeypatch.setattr(main, "MAX_REQUEST_BYTES", 16, raising=False)
    consumed = []

    async def body():
        for n, data in enumerate([b'{"url":"', b"x" * 15, b"should not be buffered"]):
            consumed.append(n)
            yield data

    async def request():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
            return await client.post("/api/analyze", content=body(), headers={"content-type": "application/json"})

    response = run(request())
    assert response.status_code == 413
    assert consumed == [0, 1]


def test_deadline_cancels_network_work_and_releases_slot(monkeypatch):
    stopped = []

    async def slow(*args, **kwargs):
        try:
            await asyncio.Event().wait()
        finally:
            stopped.append(True)

    monkeypatch.setattr(main, "resolve_redirects", slow)
    monkeypatch.setattr(main, "ANALYSIS_TIMEOUT", 0.02, raising=False)

    async def verify():
        result = await asyncio.wait_for(api({"url": "https://site.example.org", "inspect_active": True}), 0.5)
        assert result.status_code == 504
        assert stopped == [True]
        assert (await api({"url": "https://site.example.org"})).is_success

    run(verify())


def test_lookups_minimize_input_and_never_submit_on_failure(monkeypatch):
    from app import providers

    sent = []

    async def approved(*args):
        return [ipaddress.ip_address("93.184.216.34")]

    @asynccontextmanager
    async def respond(method, url, **kwargs):
        sent.append((method, str(url), kwargs))
        yield httpx.Response(429, request=httpx.Request(method, url))

    monkeypatch.setattr(providers, "resolve_public", approved)
    monkeypatch.setattr(providers, "public_response", respond)
    monkeypatch.setenv("VT_API_KEY", "test-placeholder")
    monkeypatch.setenv("URLSCAN_API_KEY", "test-placeholder")
    response = run(api({
        "url": 'https://site.example.org/private?q="SINTETICO"#fragment',
        "lookup_virustotal": True, "lookup_urlscan": True, "submit_urlscan": True,
    }))
    assert response.status_code == 200
    coverage = response.json()["coverage"]
    assert coverage["virustotal"]["lookup"]["status"] == "unavailable"
    assert coverage["urlscan"]["lookup"]["status"] == "unavailable"
    assert coverage["urlscan"]["submission"]["status"] == "skipped"
    assert [method for method, _, _ in sent] == ["GET", "GET"]
    assert base64.urlsafe_b64decode(sent[0][1].split("/")[-1] + "==") == b"https://site.example.org/"
    assert sent[1][2]["params"]["q"] == 'task.url.keyword:"https://site.example.org/"'
    assert "SINTETICO" not in response.text


class Chunks(httpx.AsyncByteStream):
    def __init__(self, *chunks):
        self.chunks = chunks
        self.closed = False
        self.yielded = 0

    async def __aiter__(self):
        for chunk in self.chunks:
            self.yielded += 1
            yield chunk

    async def aclose(self):
        self.closed = True


@pytest.mark.parametrize(
    ("result", "status", "verdict"),
    [
        ({}, "unavailable", "INCONCLUSIVO"),
        ({"malicious": 0, "suspicious": 0, "harmless": 0}, "no_data", "INCONCLUSIVO"),
        ({"malicious": 0, "suspicious": 0, "harmless": 5}, "no_indicators", "SEM INDÍCIOS"),
        ({"malicious": 2, "suspicious": 0, "harmless": 0}, "indicators", "ALTO RISCO"),
    ],
)
def test_verdict_distinguishes_absence_from_negative_evidence(monkeypatch, result, status, verdict):
    from app import providers

    monkeypatch.setenv("VT_API_KEY", "test-placeholder")

    async def approved(*args):
        return [ipaddress.ip_address("93.184.216.34")]

    @asynccontextmanager
    async def respond(method, url, **kwargs):
        payload = {"data": {"type": "url", "id": "a" * 64, "attributes": {
            "url": "https://site.example.org/", "last_analysis_stats": result,
            "last_analysis_date": int(time.time()),
        }}}
        stream = Chunks(json.dumps(payload).encode())
        response = httpx.Response(
            200, headers={"content-type": "application/json"}, stream=stream,
            request=httpx.Request(method, url),
        )
        try:
            yield response
        finally:
            await response.aclose()

    monkeypatch.setattr(providers, "public_response", respond)
    monkeypatch.setattr(providers, "resolve_public", approved)
    response = run(api({"url": "https://site.example.org/", "lookup_virustotal": True}))
    assert response.status_code == 200
    body = response.json()
    assert body["coverage"]["virustotal"]["lookup"]["status"] == status
    assert body["verdict"]["level"] == verdict


def test_dns_rejects_the_entire_mixed_address_set(monkeypatch):
    from app import network

    async def answers(*args):
        return ["2606:4700::1111", "192.0.2.12"]

    monkeypatch.setattr(network, "resolve_addresses", answers)
    with pytest.raises(network.PolicyError):
        run(network.resolve_public(httpx.URL("https://site.example.org/")))


def test_ipv4_mapped_public_address_is_dialed_as_ipv4():
    from app import network

    addresses = run(network.resolve_public(httpx.URL("https://[::ffff:8.8.4.4]/")))
    assert addresses == [ipaddress.IPv4Address("8.8.4.4")]


def test_pinned_tls_verifies_the_hostname_and_sends_sni(monkeypatch, tmp_path):
    from app import network

    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("OpenSSL é necessário para gerar o certificado efêmero de teste.")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run([
        openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=site.example.org", "-addext", "subjectAltName=DNS:site.example.org",
        "-keyout", str(key), "-out", str(cert),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(cert, key)
    client_tls = ssl.create_default_context(cafile=str(cert))
    sni = []
    server_tls.set_servername_callback(lambda _sock, name, _ctx: sni.append(name))
    requests = []

    async def serve(reader, writer):
        try:
            requests.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def local_only(url):
        assert url.host in {"site.example.org", "wrong.example.org"}
        return [ipaddress.IPv4Address("127.0.0.1")]

    original_client = httpx.AsyncClient

    def trusted_client(**kwargs):
        return original_client(verify=client_tls, **kwargs)

    monkeypatch.setattr(network, "resolve_public", local_only)
    monkeypatch.setattr(network.httpx, "AsyncClient", trusted_client)

    async def verify():
        async with await asyncio.start_server(serve, "127.0.0.1", 0, ssl=server_tls) as server:
            port = server.sockets[0].getsockname()[1]
            async with network.public_response("HEAD", httpx.URL(f"https://site.example.org:{port}/")) as response:
                assert response.status_code == 200
            with pytest.raises(httpx.ConnectError):
                async with network.public_response("HEAD", httpx.URL(f"https://wrong.example.org:{port}/")):
                    pytest.fail("TLS aceitou certificado com hostname diferente")
        assert len(requests) == 1
        assert f"host: site.example.org:{port}".encode() in requests[0].lower()
        assert sni == ["site.example.org", "wrong.example.org"]

    run(verify())


def test_cancelled_dns_keeps_its_slot_until_the_resolver_exits(monkeypatch):
    from app import network

    started, release = threading.Event(), threading.Event()

    def local_dns(host, port, *_):
        assert (host, port) == ("site.example.org.", 443)
        started.set()
        assert release.wait(2)
        return []

    monkeypatch.setattr(network.socket, "getaddrinfo", local_dns)
    monkeypatch.setattr(network, "DNS_SLOTS", asyncio.Semaphore(1))

    async def verify():
        lookup = asyncio.create_task(network.resolve_addresses("site.example.org", 443))
        try:
            while not started.is_set():
                await asyncio.sleep(0.001)
            lookup.cancel()
            with pytest.raises(asyncio.CancelledError):
                await lookup
            with pytest.raises(network.NetworkUnavailable):
                await network.resolve_addresses("site.example.org", 443)
        finally:
            release.set()
        for _ in range(100):
            if not network.DNS_SLOTS.locked():
                break
            await asyncio.sleep(0.001)
        assert await network.resolve_addresses("site.example.org", 443) == []

    run(asyncio.wait_for(verify(), 1))


def test_saturation_rejects_the_next_request_without_reading_its_body(monkeypatch):
    entered, release = asyncio.Event(), asyncio.Event()

    async def inspect(url):
        entered.set()
        await release.wait()
        return url, []

    monkeypatch.setattr(main, "ANALYSIS_SLOTS", asyncio.Semaphore(1))
    monkeypatch.setattr(main, "resolve_redirects", inspect)

    async def should_not_read():
        pytest.fail("O corpo foi lido mesmo com todos os slots ocupados")
        yield b""

    async def verify():
        first = asyncio.create_task(api({"url": "https://site.example.org/", "inspect_active": True}))
        try:
            await entered.wait()
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
                rejected = await client.post("/api/analyze", headers={"content-type": "application/json"}, content=should_not_read())
            assert rejected.status_code == 503
        finally:
            release.set()
            assert (await first).status_code == 200
        assert (await api({"url": "https://site.example.org/"})).status_code == 200

    run(asyncio.wait_for(verify(), 1))


def test_client_disconnect_cancels_analysis(monkeypatch):
    started, stopped = asyncio.Event(), asyncio.Event()
    monkeypatch.setattr(main, "ANALYSIS_SLOTS", asyncio.Semaphore(1))

    async def inspect(_):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()

    monkeypatch.setattr(main, "resolve_redirects", inspect)

    async def verify():
        messages = asyncio.Queue()
        await messages.put({
            "type": "http.request",
            "body": b'{"url":"https://site.example.org/","inspect_active":true}',
            "more_body": False,
        })
        scope = {
            "type": "http", "method": "POST", "path": "/api/analyze", "root_path": "",
            "headers": [(b"content-type", b"application/json")], "query_string": b"",
        }
        output = []

        async def send(message):
            output.append(message)

        task = asyncio.create_task(main.app(scope, messages.get, send))
        await started.wait()
        await messages.put({"type": "http.disconnect"})
        await task
        assert stopped.is_set()
        assert output[0]["status"] == 499
        assert (await api({"url": "https://site.example.org/"})).status_code == 200

    run(asyncio.wait_for(verify(), 1))


@pytest.mark.parametrize(("headers", "yielded"), [
    ({}, 2), ({"content-length": "100"}, 0), ({"content-encoding": "gzip"}, 0),
])
def test_external_response_has_an_effective_byte_limit_and_is_closed(monkeypatch, headers, yielded):
    from app import providers

    monkeypatch.setattr(providers, "MAX_PROVIDER_BYTES", 10)
    monkeypatch.setenv("VT_API_KEY", "placeholder")
    stream = Chunks(b"x" * 8, b"y" * 8, b"not consumed")

    async def approved(*args):
        return []

    @asynccontextmanager
    async def external(method, url, **kwargs):
        response = httpx.Response(
            200, headers={"content-type": "application/json", **headers}, stream=stream,
            request=httpx.Request(method, url),
        )
        try:
            yield response
        finally:
            await response.aclose()

    monkeypatch.setattr(providers, "resolve_public", approved)
    monkeypatch.setattr(providers, "public_response", external)
    response = run(api({"url": "https://site.example.org/", "lookup_virustotal": True, "submit_virustotal": True}))
    result = response.json()["coverage"]["virustotal"]
    assert result["lookup"]["status"] == "unavailable"
    assert result["submission"]["status"] == "skipped"
    assert stream.closed and stream.yielded == yielded


def test_urlscan_result_contributes_to_the_verdict(monkeypatch):
    from app import providers

    origin = "https://site.example.org/"
    scan_id = "12345678-1234-4234-8234-123456789abc"
    sent = []
    monkeypatch.setenv("URLSCAN_API_KEY", "placeholder")

    async def approved(*args):
        return []

    @asynccontextmanager
    async def external(method, url, **kwargs):
        sent.append((method, str(url)))
        task = {"url": origin, "uuid": scan_id}
        payload = {"results": [{"task": task}]} if url.path.endswith("/search/") else {
            "task": task, "page": {"url": origin}, "verdicts": {"overall": {"malicious": True, "score": 75}},
        }
        response = httpx.Response(
            200, headers={"content-type": "application/json"}, stream=Chunks(json.dumps(payload).encode()),
            request=httpx.Request(method, url),
        )
        try:
            yield response
        finally:
            await response.aclose()

    monkeypatch.setattr(providers, "resolve_public", approved)
    monkeypatch.setattr(providers, "public_response", external)
    response = run(api({"url": origin + "guide", "lookup_urlscan": True}))
    body = response.json()
    assert body["coverage"]["urlscan"]["lookup"]["status"] == "indicators"
    assert body["verdict"]["level"] == "ALTO RISCO"
    assert [signal["source"] for signal in body["signals"]] == ["urlscan"]
    assert sent == [
        ("GET", "https://urlscan.io/api/v1/search/"),
        ("GET", f"https://urlscan.io/api/v1/result/{scan_id}/"),
    ]


@pytest.mark.parametrize("lookup", [False, True])
def test_urlscan_submission_requires_opt_in_and_uses_only_the_private_origin(monkeypatch, lookup):
    from app import providers

    monkeypatch.setenv("URLSCAN_API_KEY", "placeholder")
    requests = []

    async def approved(*args):
        return []

    @asynccontextmanager
    async def external(method, url, **kwargs):
        requests.append((method, kwargs))
        body = {"results": [], "total": 0} if method == "GET" else {
            "uuid": "12345678-1234-4234-8234-123456789abc", "visibility": "private",
        }
        response = httpx.Response(
            200, headers={"content-type": "application/json"}, stream=Chunks(json.dumps(body).encode()),
            request=httpx.Request(method, url),
        )
        try:
            yield response
        finally:
            await response.aclose()

    monkeypatch.setattr(providers, "resolve_public", approved)
    monkeypatch.setattr(providers, "public_response", external)
    response = run(api({
        "url": "https://site.example.org/other?a=SINTETICO", "submit_urlscan": True, "lookup_urlscan": lookup,
    }))
    body = response.json()
    assert [method for method, _ in requests] == (["GET", "POST"] if lookup else ["POST"])
    assert requests[-1][1]["json"] == {"url": "https://site.example.org/", "visibility": "private"}
    assert body["coverage"]["urlscan"]["submission"]["status"] == "submitted"
    assert body["verdict"]["level"] == "INCONCLUSIVO"


def test_health_interface_and_original_heuristics_remain_available(monkeypatch):
    from app import providers

    async def no_external(*args, **kwargs):
        pytest.fail("A análise passiva tentou consultar um provedor")

    monkeypatch.setenv("VT_API_KEY", "placeholder")
    monkeypatch.setenv("URLSCAN_API_KEY", "placeholder")
    monkeypatch.setattr(providers, "resolve_public", no_external)

    async def verify():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
            assert (await client.get("/health")).json() == {"status": "ok"}
            html = (await client.get("/")).text
            assert "LinkGuard" in html and html.count('type="checkbox"') == 5
            assert " checked" not in html
        body = (await api({"url": "https://nubank-alert.example.org/login"})).json()
        assert body["verdict"]["level"] == "CAUTELA"
        assert any("imitação" in signal["message"] for signal in body["signals"])
        response = await api({"url": "site.example.org", "lookup_virustotal": "true"})
        assert response.status_code == 422

    run(verify())


def test_passive_signals_survive_a_successful_active_inspection(monkeypatch):
    async def clean_destination(url):
        return "https://site.example.org/", []

    monkeypatch.setattr(main, "resolve_redirects", clean_destination)
    response = run(api({"url": "https://nubank-alert.example.org/login", "inspect_active": True}))
    body = response.json()
    assert body["coverage"]["active"]["status"] == "completed"
    assert body["final_url"] == "https://site.example.org/"
    assert body["verdict"]["level"] == "CAUTELA"
    assert any(signal["source"] == "passive" and "imitação" in signal["message"] for signal in body["signals"])


def test_global_timeout_preserves_completed_provider_coverage(monkeypatch):
    from app import providers

    async def approved(*args):
        return []

    async def missing(*args):
        return {"status": "not_found"}

    async def slow_submission(*args):
        await asyncio.Event().wait()

    monkeypatch.setenv("VT_API_KEY", "placeholder")
    monkeypatch.setattr(main, "ANALYSIS_TIMEOUT", 0.03)
    monkeypatch.setattr(providers, "resolve_public", approved)
    monkeypatch.setattr(providers, "lookup_virustotal", missing)
    monkeypatch.setattr(providers, "submit_virustotal", slow_submission)
    response = run(api({
        "url": "https://site.example.org/", "lookup_virustotal": True, "submit_virustotal": True,
    }))
    assert response.status_code == 504
    coverage = response.json()["coverage"]
    assert coverage["passive"]["status"] == "completed"
    assert coverage["virustotal"]["lookup"]["status"] == "not_found"
    assert coverage["virustotal"]["submission"]["status"] == "unavailable"
    assert coverage["urlscan"]["lookup"]["status"] == "not_requested"


def test_clean_origin_reputation_does_not_erase_weak_url_signals(monkeypatch):
    from app import providers

    async def approved(*args):
        return []

    async def clean(*args):
        return {"status": "no_indicators", "counts": {"harmless": 5, "suspicious": 0, "malicious": 0}}

    monkeypatch.setenv("VT_API_KEY", "placeholder")
    monkeypatch.setattr(providers, "resolve_public", approved)
    monkeypatch.setattr(providers, "lookup_virustotal", clean)
    response = run(api({"url": "https://site.example.org/login", "lookup_virustotal": True}))
    body = response.json()
    assert body["coverage"]["virustotal"]["lookup"]["status"] == "no_indicators"
    assert body["verdict"]["level"] == "INCONCLUSIVO"
    assert any(signal["source"] == "passive" for signal in body["signals"])


@pytest.mark.parametrize(("code", "expected"), [("NotFoundError", "submitted"), ("OtherError", "skipped")])
def test_virustotal_submits_only_after_validated_absence(monkeypatch, code, expected):
    from app import providers

    requests = []
    monkeypatch.setenv("VT_API_KEY", "placeholder")

    async def approved(*args):
        return []

    @asynccontextmanager
    async def external(method, url, **kwargs):
        requests.append((method, kwargs))
        status, payload = (404, {"error": {"code": code}}) if method == "GET" else (
            200, {"data": {"type": "analysis", "id": "synthetic-analysis"}},
        )
        response = httpx.Response(
            status, headers={"content-type": "application/json"}, stream=Chunks(json.dumps(payload).encode()),
            request=httpx.Request(method, url),
        )
        try:
            yield response
        finally:
            await response.aclose()

    monkeypatch.setattr(providers, "resolve_public", approved)
    monkeypatch.setattr(providers, "public_response", external)
    response = run(api({
        "url": "https://site.example.org/private?query=SINTETICO", "lookup_virustotal": True, "submit_virustotal": True,
    }))
    assert response.json()["coverage"]["virustotal"]["submission"]["status"] == expected
    if expected == "submitted":
        assert [method for method, _ in requests] == ["GET", "POST"]
        assert requests[-1][1]["data"] == {"url": "https://site.example.org/"}
    else:
        assert [method for method, _ in requests] == ["GET"]
