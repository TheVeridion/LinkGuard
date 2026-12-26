import asyncio
import json
import socket
import stat
import time
from contextlib import asynccontextmanager

import httpx
import pytest

from app import edge, main, network, providers
from app.security import Settings


def call(payload, settings=None):
    async def send():
        app = main.create_app(settings)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8787") as client:
            return await client.post("/api/analyze", json=payload)
    return asyncio.run(send())


def test_ind01_uts46_preserves_sharp_s_identity():
    unicode_url = network.normalize_url("https://faß.de/")
    assert unicode_url == "https://xn--fa-hia.de/"
    assert network.normalize_url(unicode_url) == unicode_url
    assert httpx.URL(unicode_url).raw_host == b"xn--fa-hia.de"
    assert network.normalize_url("https://fass.de/") != unicode_url


@pytest.mark.parametrize("url", ["https://１２７。０。０。１/", "https://0x7f000001/", "https://xn--.example.org/"])
def test_ind01_rejects_ambiguous_authorities(url):
    with pytest.raises(network.PolicyError):
        network.normalize_url(url)


def test_ind02_intermediate_risk_survives_benign_final_and_reports_once(monkeypatch):
    initial = "https://site.example.org/start"
    intermediate = "https://nubank-alert.example.org/login"
    final = "https://site.example.org/end"

    async def redirects(url, **_):
        assert url == initial
        return final, [
            network.Hop(initial, 302, intermediate),
            network.Hop(intermediate, 302, intermediate + "/step"),
            network.Hop(intermediate + "/step", 302, final),
            network.Hop(final, 200, None),
        ]

    async def reputation(name, url, data):
        if name == "virustotal":
            data["lookup"] = providers.state("no_indicators", counts={"harmless": 9, "malicious": 0, "suspicious": 0})

    monkeypatch.setattr(main, "resolve_redirects", redirects)
    monkeypatch.setattr(main, "analyze_provider", reputation)
    monkeypatch.setenv("VT_API_KEY", "synthetic")
    config = Settings.from_env({"LINKGUARD_OFFLINE": "false"})
    result = call({"url": initial, "inspect_active": True, "lookup_virustotal": True}, config).json()
    assert result["verdict"]["level"] == "CAUTELA"
    assert len([item for item in result["signals"] if "imitação" in item["message"]]) == 1


class Stream(httpx.AsyncByteStream):
    def __init__(self, body):
        self.body = body

    async def __aiter__(self):
        yield self.body


@pytest.mark.parametrize(("reported", "identifier", "expected"), [
    ("https://site.example.org", "a" * 64, "no_indicators"),
    ("https://other.example.org/", "a" * 64, "unavailable"),
    ("https://site.example.org/private", "a" * 64, "unavailable"),
    ("https://site.example.org/?synthetic=1", "a" * 64, "unavailable"),
    (None, "a" * 64, "unavailable"),
    ("https://site.example.org/", "not-an-id", "unavailable"),
])
def test_ind03_reputation_needs_matching_object_identity(monkeypatch, reported, identifier, expected):
    payload = {"data": {"id": identifier, "type": "url", "attributes": {
        "url": reported, "last_analysis_stats": {"harmless": 5, "malicious": 0, "suspicious": 0},
        "last_analysis_date": int(time.time()),
    }}}

    @asynccontextmanager
    async def response(method, url, **kwargs):
        r = httpx.Response(
            200, headers={"content-type": "application/json"},
            stream=Stream(json.dumps(payload).encode()), request=httpx.Request(method, url),
        )
        try:
            yield r
        finally:
            await r.aclose()

    monkeypatch.setattr(providers, "public_response", response)
    result = asyncio.run(providers.provider_operation(providers.lookup_virustotal, "https://site.example.org/", "synthetic"))
    assert result["status"] == expected
    if expected == "no_indicators":
        assert result["freshness"] == "recent"


def test_ind04_percent_decoding_is_for_heuristics_only():
    raw = "https://site.example.org/%6Cogin"
    response = call({"url": raw}).json()
    assert response["heuristics"]["score"] == 4
    assert response["signals"][0]["origins"] == ["https://site.example.org/"]
    assert "%6Cogin" in network.normalize_url(raw)
    doubled = call({"url": "https://site.example.org/%256Cogin"}).json()
    assert doubled["heuristics"]["score"] == 0


def test_ind05_edge_cancels_upstream_on_client_disconnect(monkeypatch):
    async def verify():
        started, closed = asyncio.Event(), asyncio.Event()
        started_request = False
        sent = []

        async def pending(*args):
            try:
                started.set()
                await asyncio.Event().wait()
            finally:
                closed.set()

        async def receive():
            nonlocal started_request
            if not started_request:
                started_request = True
                return {"type": "http.request", "body": b"{}", "more_body": False}
            await started.wait()
            return {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)

        monkeypatch.setattr(edge, "forward", pending, raising=False)
        scope = {"type":"http", "path":"/api/analyze", "method":"POST", "scheme":"http",
                 "headers":[(b"host",b"localhost"), (b"content-type", b"application/json")]}
        await asyncio.wait_for(edge.create_edge("local")(scope, receive, send), 1)
        assert closed.is_set() and sent == []
    asyncio.run(verify())


def test_ind06_edge_health_probes_actual_http_forwarding(monkeypatch):
    from app import healthcheck
    observed = []

    class Response:
        status = 200

        def read(self, size):
            assert size <= 4096
            return b'{"status":"ok"}'

    class Connection:
        def __init__(self, host, port, timeout):
            assert (host, port) == ("127.0.0.1", 8080)

        def request(self, method, path, headers):
            observed.append((method, path, headers))

        def getresponse(self):
            return Response()

        def close(self):
            pass

    monkeypatch.setenv("LINKGUARD_EDGE_TRANSPORT", "local")
    monkeypatch.setenv("LINKGUARD_PORT", "18787")
    monkeypatch.setattr(healthcheck.http.client, "HTTPConnection", Connection)
    assert healthcheck.edge_health() == 0
    assert observed == [("GET", "/health", {"Host": "127.0.0.1:18787"})]


def test_ind07_passive_https_does_not_claim_verified_tls():
    body = call({"url":"https://site.example.org/"}).json()
    assert body["coverage"]["active"]["status"] == "not_requested"
    assert not any("TLS verificado" in item for item in body["heuristics"]["positives"])
    assert any("TLS não verificado" in item for item in body["heuristics"]["positives"])


def test_offline_policy_rejects_network_work_even_when_requested(monkeypatch):
    async def fail(*args):
        pytest.fail("O perfil offline tentou iniciar rede")

    monkeypatch.setattr(main, "resolve_redirects", fail)
    monkeypatch.setattr(main, "analyze_provider", fail)
    config = Settings.from_env({"LINKGUARD_OFFLINE": "true"})
    body = call({"url":"https://site.example.org/","inspect_active":True,"lookup_virustotal":True}, config).json()
    assert body["coverage"]["active"]["status"] == "unavailable"
    assert body["coverage"]["virustotal"]["lookup"]["status"] == "unavailable"
    assert body["verdict"]["level"] == "INCONCLUSIVO"


def test_unknown_flags_are_rejected():
    response = call({"url":"https://site.example.org/", "inspect_actve": True})
    assert response.status_code == 422
    assert response.json()["code"] == "invalid_input"


def test_socket_path_with_non_socket_is_not_replaced(tmp_path):
    from app.serve import bind_backend_socket
    tmp_path.chmod(0o770)
    path = tmp_path / "backend.sock"
    path.write_text("synthetic")
    with pytest.raises(OSError):
        bind_backend_socket(path)
    assert path.read_text() == "synthetic"


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="Unix socket required")
def test_live_socket_is_not_replaced_and_mode_is_restricted(tmp_path):
    from app.serve import bind_backend_socket
    tmp_path.chmod(0o770)
    path = tmp_path / "backend.sock"
    with bind_backend_socket(path) as listener:
        assert stat.S_IMODE(path.lstat().st_mode) == 0o660
        initial = path.lstat().st_ino
        with pytest.raises(OSError):
            bind_backend_socket(path)
        assert path.lstat().st_ino == initial
        assert listener.getsockname() == str(path)



def test_provider_lookup_tasks_are_independent(monkeypatch):
    started = set()
    gate = None

    async def independent(name, url, coverage):
        nonlocal gate
        if gate is None:
            gate = asyncio.Event()
        started.add(name)
        if len(started) == 2:
            gate.set()
        await gate.wait()
        coverage["lookup"] = providers.state("no_data")

    monkeypatch.setattr(main, "analyze_provider", independent)
    monkeypatch.setenv("VT_API_KEY", "synthetic")
    monkeypatch.setenv("URLSCAN_API_KEY", "synthetic")
    monkeypatch.setattr(main, "ANALYSIS_TIMEOUT", 1)
    config = Settings.from_env({"LINKGUARD_OFFLINE": "false"})
    response = call({"url":"https://site.example.org/","lookup_virustotal":True,"lookup_urlscan":True}, config)
    assert response.status_code == 200 and started == {"virustotal", "urlscan"}


def test_stale_provider_timestamp_is_labeled_and_future_timestamp_is_unknown():
    assert providers.analysis_date("2000-01-01T00:00:00Z")["freshness"] == "stale"
    assert providers.analysis_date("2999-01-01T00:00:00Z") == {"freshness": "unknown"}
    assert providers.analysis_date(True) == {"freshness": "unknown"}


def test_edge_refuses_ambiguous_framing_metadata_before_backend(monkeypatch):
    async def no_forward(*args):
        pytest.fail("Invalid framing was forwarded")

    async def send():
        monkeypatch.setattr(edge, "forward", no_forward)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=edge.create_edge("local")), base_url="http://localhost") as client:
            return await client.post("/api/analyze", headers=[
                ("content-type","application/json"), ("content-length","2"), ("transfer-encoding","chunked")
            ], content=b"{}")
    response = asyncio.run(send())
    assert response.status_code == 400
    assert response.json()["code"] == "ambiguous_headers"


def test_private_host_is_blocked_before_provider_http(monkeypatch):
    async def no_http(*args, **kwargs):
        pytest.fail("A private host reached a provider")

    monkeypatch.setenv("VT_API_KEY", "synthetic-placeholder")
    monkeypatch.setattr(providers, "provider_operation", no_http)
    outcome = {"lookup": providers.state("pending"), "submission": providers.state("pending")}
    asyncio.run(providers.analyze_provider("virustotal", httpx.URL("https://host.local/"), outcome))
    assert outcome["lookup"]["status"] == outcome["submission"]["status"] == "blocked"


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="Unix socket required")
def test_stale_owned_socket_can_be_replaced(tmp_path):
    from app.serve import bind_backend_socket
    tmp_path.chmod(0o770)
    path = tmp_path / "backend.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stale:
        stale.bind(str(path))
    with bind_backend_socket(path):
        assert stat.S_IMODE(path.stat().st_mode) == 0o660


def test_brand_substrings_inside_a_word_are_not_imitation_signals():
    body = call({"url":"https://revivo.example.org/"}).json()
    assert not any("imitação" in item["message"] for item in body["signals"])
