import asyncio
import socket
import sys
from contextlib import asynccontextmanager

import httpx
import pytest

from app import main, network
from app.security import Settings


def test_online_flag_without_host_proof_prevents_transport(monkeypatch):
    async def forbidden(*args, **kwargs):
        raise AssertionError("egress attempted without host proof")

    monkeypatch.setattr(main, "resolve_redirects", forbidden)
    app = main.create_app(Settings.from_env({"LINKGUARD_OFFLINE": "false"}))

    async def request():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://127.0.0.1:8787") as client:
            return await client.post("/api/analyze", json={"url":"https://site.example.org/",
                                                           "inspect_active":True})

    response = asyncio.run(request())
    assert response.status_code == 200
    assert response.json()["coverage"]["active"]["status"] == "unavailable"


def test_expansion_keeps_partial_chain_and_separates_query_origins(monkeypatch):
    requested = []

    @asynccontextmanager
    async def public_response(method, url):
        requested.append((method, str(url)))
        if len(requested) == 1:
            yield httpx.Response(302, headers={"location":"https://next.example.org/p?synthetic_option=2"})
        else:
            raise network.NetworkUnavailable("local fixture")

    monkeypatch.setattr(network,"public_response",public_response)
    result = asyncio.run(network.inspect_redirects("https://site.example.org/p?synthetic_option=1",
                                                  method="GET", query_origins=("https://site.example.org/",)))
    assert result.status == "partial"
    assert result.terminal is None and len(result.hops) == 1 and result.query_omitted
    assert requested == [("GET","https://site.example.org/p?synthetic_option=1"),
                         ("GET","https://next.example.org/p")]


def test_rdap_uses_icann_boundary_and_checks_exact_identity():
    from app import rdap

    assert rdap.registered_domain("project.github.io") == "github.io"
    assert rdap.registered_domain("127.0.0.1") is None
    payload = {"objectClassName":"domain","rdapConformance":["rdap_level_0"],
               "ldhName":"other.example.org","events":[]}
    assert rdap.registration(payload, "example.org") is None


async def lab_policy():
    return True


async def analyze(payload, *, policy=lab_policy):
    app = main.create_app(Settings.from_env({"LINKGUARD_OFFLINE": "false"}), egress_check=policy)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="http://127.0.0.1:8787") as client:
        return await client.post("/api/analyze", json=payload)


@pytest.fixture
def favorable_reputation(monkeypatch):
    import base64
    import json
    from datetime import datetime, timezone
    from app import providers

    async def public_address(url):
        return []

    @asynccontextmanager
    async def provider_response(method, url, **kwargs):
        assert method == "GET" and url.host == "www.virustotal.com"
        token = url.path.rsplit("/", 1)[1]
        origin = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)).decode()
        attributes = {
            "url": origin,
            "last_analysis_stats": {"harmless": 8, "suspicious": 0, "malicious": 0},
            "last_analysis_date": int(datetime.now(timezone.utc).timestamp()),
        }
        payload = {"data": {"type": "url", "id": "a" * 64, "attributes": attributes}}
        request = httpx.Request(method, url)
        yield httpx.Response(200, request=request, headers={"content-type": "application/json"},
                             stream=httpx.ByteStream(json.dumps(payload).encode()))

    monkeypatch.setattr(providers, "provider_key", lambda provider: "synthetic")
    monkeypatch.setattr(providers, "resolve_public", public_address)
    monkeypatch.setattr(providers, "public_response", provider_response)


@pytest.mark.parametrize(("destination", "target", "level", "evaluated_origin"), [
    ("https://other.example.net/read", "initial", "INCONCLUSIVO", "https://other.example.net/"),
    ("https://other.example.net/read", "final", "SEM INDÍCIOS", "https://other.example.net/"),
    ("https://site.example.org/read", "initial", "SEM INDÍCIOS", "https://site.example.org/"),
    ("https://other.example.org/read", "initial", "INCONCLUSIVO", "https://other.example.org/"),
])
def test_reputation_verdict_compares_observed_and_consulted_origins(
        monkeypatch, favorable_reputation, destination, target, level, evaluated_origin):
    @asynccontextmanager
    async def response(method, url):
        yield (httpx.Response(302, headers={"location": destination}) if url.path == "/start"
               else httpx.Response(200))

    monkeypatch.setattr(network, "public_response", response)
    result = asyncio.run(analyze({
        "url": "https://site.example.org/start", "inspect_active": True,
        "lookup_virustotal": True, "reputation_target": target,
    })).json()

    assert result["verdict"]["level"] == level
    assert result["verdict"]["origin"] == evaluated_origin
    lookup = result["coverage"]["virustotal"]["lookup"]
    assert lookup["consulted_origin"] == (evaluated_origin if target == "final" else "https://site.example.org/")
    assert lookup["result_obtained"] is True


@pytest.mark.parametrize(("terminal_code", "inspection_status"), [(503, "partial"), (None, "partial")])
def test_incomplete_inspection_never_inherits_favorable_initial_reputation(
        monkeypatch, favorable_reputation, terminal_code, inspection_status):
    @asynccontextmanager
    async def response(method, url):
        if url.host == "site.example.org":
            yield httpx.Response(302, headers={"location": "https://other.example.net/read"})
        elif terminal_code is None:
            raise network.PolicyError("synthetic policy result")
        else:
            yield httpx.Response(terminal_code)

    monkeypatch.setattr(network, "public_response", response)
    result = asyncio.run(analyze({
        "url": "https://site.example.org/", "inspect_active": True, "lookup_virustotal": True,
    })).json()
    assert result["coverage"]["active"]["status"] == inspection_status
    assert result["coverage"]["active"]["reason"] == ("policy" if terminal_code is None else "http_status")
    if terminal_code is None:
        assert any(s["source"] == "active" and "bloqueou" in s["message"] for s in result["signals"])
    assert result["verdict"]["level"] == "INCONCLUSIVO"
    assert result["verdict"]["scope"] == "destination_unknown"


def test_passive_reputation_stays_scoped_to_the_initial_origin(favorable_reputation):
    result = asyncio.run(analyze({
        "url": "https://site.example.org/contato/pixel", "lookup_virustotal": True,
    })).json()

    assert result["heuristics"]["score"] == 0
    assert result["verdict"]["level"] == "SEM INDÍCIOS"
    assert result["verdict"]["scope"] == "initial_origin"
    assert result["final_url"] is None


def test_omitted_query_limits_favorable_verdict(monkeypatch, favorable_reputation):
    @asynccontextmanager
    async def response(method, url):
        assert not url.query
        yield httpx.Response(200)

    monkeypatch.setattr(network, "public_response", response)
    result = asyncio.run(analyze({
        "url": "https://site.example.org/?option=synthetic", "inspect_active": True,
        "lookup_virustotal": True,
    })).json()

    assert result["coverage"]["active"]["query_omitted"] is True
    assert result["verdict"]["level"] == "INCONCLUSIVO"


def test_sensitive_confirmation_precedes_query_omission(monkeypatch):
    @asynccontextmanager
    async def response(method, url):
        yield httpx.Response(200)

    monkeypatch.setattr(network, "public_response", response)
    result = asyncio.run(analyze({
        "url": "https://site.example.org/?token=synthetic-private-value", "inspect_active": True,
    }))

    assert result.json()["coverage"]["active"]["status"] == "blocked"
    assert "synthetic-private-value" not in result.text


def test_independent_signals_accumulate_and_repeats_keep_their_origins(monkeypatch):
    start = "https://xn--bcher-kva.example.org/"
    intermediate = "https://xn--bcher-kva.example.net/"
    terminal = "https://docs12345.example.org/"
    redirects = {start: intermediate, intermediate: terminal}

    @asynccontextmanager
    async def response(method, url):
        location = redirects.get(str(url))
        yield httpx.Response(302, headers={"location": location}) if location else httpx.Response(200)

    monkeypatch.setattr(network, "public_response", response)
    result = asyncio.run(analyze({"url": start, "inspect_active": True})).json()

    assert result["heuristics"]["score"] == 25
    assert result["verdict"]["level"] == "CAUTELA"
    assert len(result["signals"]) == 2
    assert result["signals"][0]["origins"] == [start, intermediate]


@pytest.fixture
def rdap_transport(monkeypatch, request):
    from collections import OrderedDict
    from datetime import datetime, timezone
    import json
    from app import rdap

    finished = asyncio.Event()
    registration = getattr(request, "param", "2005-01-01T00:00:00Z")

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 12, 8, tzinfo=timezone.utc).astimezone(tz)

    @asynccontextmanager
    async def response(method, url, **kwargs):
        payload = {
            "objectClassName": "domain", "ldhName": url.path.rsplit("/", 1)[1],
            "rdapConformance": ["rdap_level_0"],
            "events": [{"eventAction": "registration", "eventDate": registration}] if registration else [],
        }
        yield httpx.Response(200, request=httpx.Request(method, url),
                             headers={"content-type": "application/rdap+json"},
                             stream=httpx.ByteStream(json.dumps(payload).encode()))
        finished.set()

    monkeypatch.setattr(rdap, "CACHE", OrderedDict())
    monkeypatch.setattr(rdap, "datetime", Clock)
    monkeypatch.setattr(rdap, "public_response", response)
    return finished


def test_unrelated_rdap_does_not_complete_coverage_for_the_terminal_origin(
        monkeypatch, favorable_reputation, rdap_transport):
    @asynccontextmanager
    async def response(method, url):
        yield (httpx.Response(302, headers={"location": "https://other.example.net/"})
               if url.host == "site.example.org" else httpx.Response(200))

    monkeypatch.setattr(network, "public_response", response)
    result = asyncio.run(analyze({
        "url": "https://site.example.org/", "inspect_active": True,
        "lookup_virustotal": True, "reputation_target": "final", "lookup_rdap": True,
    })).json()

    assert result["coverage"]["rdap"]["domain"] == "example.org"
    assert result["coverage"]["rdap"]["status"] == "completed"
    assert result["verdict"]["level"] == "INCONCLUSIVO"


def test_deadline_retains_rdap_result_and_requested_provider_scope(monkeypatch, rdap_transport):
    from app import providers

    async def public_address(url):
        return []

    @asynccontextmanager
    async def slow_provider(method, url, **kwargs):
        await rdap_transport.wait()
        await asyncio.Future()
        yield  # The outer deadline owns cancellation of this operation.

    monkeypatch.setattr(main, "ANALYSIS_TIMEOUT", 0.15)
    monkeypatch.setattr(providers, "provider_key", lambda provider: "synthetic")
    monkeypatch.setattr(providers, "resolve_public", public_address)
    monkeypatch.setattr(providers, "public_response", slow_provider)
    response = asyncio.run(analyze({
        "url": "https://site.example.org/", "lookup_rdap": True, "lookup_virustotal": True,
    }))

    assert response.status_code == 504
    coverage = response.json()["coverage"]
    assert coverage["rdap"]["status"] == "completed"
    assert coverage["rdap"]["domain"] == "example.org"
    assert coverage["virustotal"]["lookup"]["scope"] == "initial"
    assert coverage["virustotal"]["lookup"]["reason"] == "deadline"


@pytest.mark.parametrize(("malicious", "verdict"), [(2, "ALTO RISCO"), (0, "INCONCLUSIVO")])
def test_global_deadline_preserves_completed_evidence_without_favorable_verdict(monkeypatch, malicious, verdict):
    import json
    from datetime import datetime, timezone
    from app import providers

    completed = asyncio.Event()
    terminal = "https://other.example.org/"

    @asynccontextmanager
    async def inspection_response(method, url):
        if url.host == "site.example.org":
            yield httpx.Response(302, headers={"location": terminal + ("login" if malicious else "read")})
        else:
            yield httpx.Response(200)

    async def public_address(url):
        return []

    @asynccontextmanager
    async def provider_response(method, url, **kwargs):
        if url.host == "urlscan.io":
            await completed.wait()
            await asyncio.Future()
        payload = {"data": {"type": "url", "id": "a" * 64, "attributes": {
            "url": terminal, "last_analysis_date": int(datetime.now(timezone.utc).timestamp()),
            "last_analysis_stats": {"malicious": malicious, "suspicious": 0, "harmless": 1},
        }}}
        yield httpx.Response(200, request=httpx.Request(method, url), headers={"content-type": "application/json"},
                             stream=httpx.ByteStream(json.dumps(payload).encode()))
        completed.set()

    monkeypatch.setattr(main, "ANALYSIS_TIMEOUT", 0.2)
    monkeypatch.setattr(network, "public_response", inspection_response)
    monkeypatch.setattr(providers, "provider_key", lambda _: "synthetic")
    monkeypatch.setattr(providers, "resolve_public", public_address)
    monkeypatch.setattr(providers, "public_response", provider_response)
    response = asyncio.run(analyze({
        "url": "https://site.example.org/start", "inspect_active": True, "reputation_target": "final",
        "lookup_virustotal": True, "lookup_urlscan": True,
    }))

    assert response.status_code == 504
    result = response.json()
    coverage = result["coverage"]
    assert coverage["virustotal"]["lookup"]["counts"]["malicious"] == malicious
    assert coverage["virustotal"]["lookup"]["consulted_origin"] == terminal
    assert coverage["urlscan"]["lookup"]["reason"] == "deadline"
    assert [hop["url"] for hop in coverage["active"]["observed_chain"]] == ["https://site.example.org/", terminal]
    assert result["heuristics"]["score"] == (4 if malicious else 0)
    assert result["verdict"]["level"] == verdict
    assert [item["source"] for item in result["signals"]] == (["active", "virustotal"] if malicious else [])


def test_global_deadline_keeps_headers_observed_before_inspection_cleanup(monkeypatch):
    @asynccontextmanager
    async def response(method, url):
        yield httpx.Response(302, headers={"location": "https://other.example.org/private?option=synthetic"})
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            # Model a close that outlasts the inspection deadline and is then interrupted by the global deadline.
            await asyncio.Future()

    monkeypatch.setattr(main, "ANALYSIS_TIMEOUT", 0.2)
    monkeypatch.setattr(network, "public_response", response)
    reply = asyncio.run(analyze({"url": "https://site.example.org/login", "inspect_active": True}))

    assert reply.status_code == 504
    result = reply.json()
    active = result["coverage"]["active"]
    assert active["status"] == "partial" and active["reason"] == "deadline"
    assert active["terminal_observed"] is False
    assert [hop["location"] for hop in active["observed_chain"]] == ["https://other.example.org/"]
    assert result["heuristics"]["score"] == 4
    assert result["verdict"]["level"] == "INCONCLUSIVO"
    assert "/private" not in reply.text and "option=synthetic" not in reply.text


def test_sensitive_cross_origin_requires_its_own_approval(monkeypatch):
    calls = []

    @asynccontextmanager
    async def respond(method, url):
        calls.append(str(url))
        yield httpx.Response(302, headers={"location": "https://other.example.org/reset-password"})

    monkeypatch.setattr(network, "public_response", respond)
    result = asyncio.run(network.inspect_redirects("https://site.example.org/start", method="GET",
                                                  confirm_sensitive=True))
    assert calls == ["https://site.example.org/start"]
    assert result.reason == "sensitive_confirmation" and result.status == "partial"


def test_policy_revocation_between_dns_and_connect(monkeypatch):
    import pytest

    checks = []
    resolved = []

    async def policy():
        checks.append(True)
        return len(checks) == 1

    async def answer(host, port):
        resolved.append((host, port))
        return ["93.184.216.34"]

    def forbidden(*args, **kwargs):
        pytest.fail("client opened after policy revocation")

    monkeypatch.setattr(network, "resolve_addresses", answer)
    monkeypatch.setattr(network.httpx, "AsyncClient", forbidden)

    async def request():
        token = network.EGRESS_CHECK.set(policy)
        try:
            async with network.public_response("GET", httpx.URL("https://site.example.org/")):
                pytest.fail("expected denied connection")
        finally:
            network.EGRESS_CHECK.reset(token)

    with pytest.raises(network.NetworkUnavailable):
        asyncio.run(request())
    assert len(checks) == 2 and resolved == [("site.example.org",443)]


def test_get_requires_extra_consent():
    result = asyncio.run(analyze({"url":"https://site.example.org/", "inspect_active":True,
                                  "inspect_method":"GET"}))
    assert result.status_code == 422


def test_explicit_reveal_and_final_origin_reputation(monkeypatch):
    private = "https://final.example.org/caminho-sintetico?test=1"
    collected = []
    observed = []

    async def follow(url, **kwargs):
        return network.Inspection("completed", private, (
            network.Hop(url, 302, private), network.Hop(private, 200, None),
        ))

    async def provider(name, url, result):
        collected.append((name, str(url)))
        result["lookup"].update(status="not_found")

    async def rdap(host):
        observed.append(host)
        return {"status":"unavailable"}

    monkeypatch.setattr(main, "inspect_redirects", follow)
    monkeypatch.setattr(main, "analyze_provider", provider)
    monkeypatch.setattr(main, "lookup_rdap", rdap)
    monkeypatch.setenv("VT_API_KEY", "synthetic")
    payload = {"url":"https://site.example.org/", "inspect_active":True, "inspect_method":"GET",
               "confirm_sensitive":True, "lookup_virustotal":True, "reputation_target":"final",
               "lookup_rdap":True, "rdap_target":"final"}
    masked = asyncio.run(analyze(payload))
    revealed = asyncio.run(analyze({**payload,"reveal_destination":True}))
    assert masked.status_code == revealed.status_code == 200
    assert "caminho-sintetico" not in masked.text
    assert revealed.json()["observed_url"] == private
    assert collected == [("virustotal","https://final.example.org/")] * 2
    assert observed == ["final.example.org"] * 2
    assert revealed.json()["coverage"]["virustotal"]["lookup"]["scope"] == "final"
    assert [hop["role"] for hop in revealed.json()["redirects"]] == ["initial","terminal"]
    assert revealed.json()["domain_identity"]["intermediate"] == []


def test_partial_chain_keeps_intermediate_risk_and_skips_unknown_final(monkeypatch):
    async def follow(url, **kwargs):
        intermediate = "https://nubank-login.example.org/path"
        return network.Inspection("partial", None, (
            network.Hop(url,302,intermediate), network.Hop(intermediate,302,"https://unavailable.example.org/"),
        ), "timeout")

    async def provider(*args):
        raise AssertionError("reputation attempted for an unknown final origin")

    monkeypatch.setattr(main, "inspect_redirects", follow)
    monkeypatch.setattr(main, "analyze_provider", provider)
    monkeypatch.setenv("URLSCAN_API_KEY", "synthetic")
    response = asyncio.run(analyze({"url":"https://site.example.org/", "inspect_active":True,
                                   "inspect_method":"GET","confirm_sensitive":True,
                                   "lookup_urlscan":True,"reputation_target":"final"}))
    result = response.json()
    assert response.status_code == 200 and result["final_url"] is None
    assert result["inspection"]["status"] == "partial"
    assert result["coverage"]["urlscan"]["lookup"]["status"] == "unavailable"
    assert any("imitação" in signal["message"] for signal in result["signals"])


def test_rdap_snapshot_selects_authority_and_uses_only_registration():
    from datetime import datetime, timezone
    from app import rdap

    fixed_now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    assert rdap.registered_domain("www.example.co.uk") == "example.co.uk"
    assert rdap.registered_domain("a.www.ck") == "www.ck"
    assert rdap.registered_domain("a.b.ck") == "a.b.ck"
    assert rdap.registered_domain("device.home.arpa") is None
    assert rdap.endpoints("example.com", fixed_now)[0].path.endswith("/domain/example.com")
    result = rdap.registration({"objectClassName":"domain","ldhName":"EXAMPLE.COM",
                                "rdapConformance":["rdap_level_0"],"entities":[{"secret":"synthetic"}],
                                "events":[{"eventAction":"last changed","eventDate":"2026-12-01T00:00:00Z"},
                                          {"eventAction":"registration","eventDate":"2026-11-01T00:00:00Z"}]},
                               "example.com", fixed_now)
    assert result == {"registered_at":"2026-11-01T00:00:00+00:00","age_days":30}


def test_rdap_reads_minimized_fixture_and_caches_the_registered_domain(monkeypatch):
    import json
    from app import rdap

    class Body(httpx.AsyncByteStream):
        async def __aiter__(self):
            payload = {"objectClassName":"domain","ldhName":"example.org","rdapConformance":["rdap_level_0"],
                       "entities":[{"secret":"synthetic"}],
                       "events":[{"eventAction":"registration","eventDate":"2000-01-01T00:00:00Z"}]}
            yield json.dumps(payload).encode()

    times = []
    monkeypatch.setattr(rdap,"CACHE",rdap.OrderedDict())
    monkeypatch.setattr(rdap, "endpoints", lambda domain, now: (httpx.URL("https://rdap.example.org/domain/" + domain),))

    @asynccontextmanager
    async def request(method, url, *, headers):
        times.append((method,str(url),headers))
        yield httpx.Response(200, headers={"content-type":"application/rdap+json"}, stream=Body())

    monkeypatch.setattr(rdap,"public_response",request)
    result = asyncio.run(rdap.lookup_rdap("one.example.org"))
    second = asyncio.run(rdap.lookup_rdap("two.example.org"))
    assert result == second
    assert set(result) == {"domain","observed_at","registered_at","age_days","status","authority_origin"}
    assert times == [("GET","https://rdap.example.org/domain/example.org",{"accept":"application/rdap+json"})]


def test_actual_inspection_timeout_keeps_completed_hops(monkeypatch):
    visited = []

    @asynccontextmanager
    async def respond(method, url):
        visited.append(str(url))
        if len(visited) > 1:
            await asyncio.sleep(1)
        yield httpx.Response(302, headers={"location":"https://next.example.org/p"})

    monkeypatch.setattr(network, "INSPECTION_TIMEOUT", 0.03)
    monkeypatch.setattr(network, "public_response", respond)
    result = asyncio.run(network.inspect_redirects("https://site.example.org/"))
    assert result.status == "partial" and result.reason == "timeout" and result.terminal is None
    assert [hop.url for hop in result.hops] == ["https://site.example.org/"]


def test_online_proof_requires_fresh_root_peer_and_expected_policy(monkeypatch):
    import stat
    import struct
    from types import SimpleNamespace
    from app import egress

    digest = "a" * 64
    monkeypatch.setenv("LINKGUARD_EGRESS_POLICY_SHA256", digest)
    observed = []
    case = {"uid":0,"repeat":True,"digest":digest}

    class Link:
        def lstat(self):
            return SimpleNamespace(st_uid=0, st_mode=stat.S_IFSOCK)
        def __str__(self):
            return "local-fixture"
        parent = SimpleNamespace(lstat=lambda: SimpleNamespace(st_uid=0,st_mode=stat.S_IFDIR|0o755))

    class Peer:
        def getsockopt(self, *args):
            return struct.pack("3i",1,case["uid"],0)

    class Writer:
        def get_extra_info(self, key):
            return Peer()
        def write(self, value):
            observed.append(value)
        async def drain(self):
            pass
        def close(self):
            pass

    class Reader:
        async def readline(self):
            request = observed[-1].rstrip(b"\n") if case["repeat"] else b"stale_challenge"
            return request + b" " + case["digest"].encode() + b"\n"

    async def connect(*args, **kwargs):
        return Reader(), Writer()

    monkeypatch.setattr(egress, "SOCKET_PATH", Link())
    monkeypatch.setattr(egress.asyncio, "open_unix_connection", connect)
    assert asyncio.run(egress.host_egress_available()) is True
    case["repeat"] = False
    assert asyncio.run(egress.host_egress_available()) is False
    case.update(repeat=True,digest="b" * 64)
    assert asyncio.run(egress.host_egress_available()) is False
    case.update(digest=digest,uid=10001)
    assert asyncio.run(egress.host_egress_available()) is False


def test_provider_uses_mounted_secret_with_strict_format(monkeypatch, tmp_path):
    from app import providers

    monkeypatch.setattr(providers, "SECRETS_DIRECTORY", tmp_path)
    monkeypatch.setenv("VT_API_KEY","synthetic_legacy")
    p = tmp_path / "virustotal"
    p.write_text("synthetic_mounted\n", encoding="ascii")
    assert providers.provider_key("virustotal") == "synthetic_mounted"
    p.write_text("invalid synthetic\n", encoding="ascii")
    assert not providers.provider_available("virustotal")
    p.unlink()
    p.symlink_to(tmp_path / "missing")
    assert not providers.provider_available("virustotal")


def test_global_provider_timeout_preserves_redacted_chain(monkeypatch):
    hidden = "https://final.example.org/private-synthetic-path"
    async def follow(url, **kwargs):
        return network.Inspection("completed", hidden, (
            network.Hop(url,302,hidden), network.Hop(hidden,200,None),
        ))

    async def slow_provider(*args):
        await asyncio.sleep(1)

    monkeypatch.setattr(main, "ANALYSIS_TIMEOUT", 0.08)
    monkeypatch.setattr(main, "inspect_redirects", follow)
    monkeypatch.setattr(main, "analyze_provider", slow_provider)
    monkeypatch.setenv("VT_API_KEY", "synthetic")
    response = asyncio.run(analyze({"url":"https://site.example.org/", "inspect_active":True,
                                   "inspect_method":"GET","confirm_sensitive":True,"lookup_virustotal":True}))
    assert response.status_code == 504
    assert "private-synthetic-path" not in response.text
    chain = response.json()["coverage"]["active"]["observed_chain"]
    assert [hop["url"] for hop in chain] == ["https://site.example.org/", "https://final.example.org/"]


def test_transport_falls_back_to_another_prevalidated_address(monkeypatch):
    original_client = httpx.AsyncClient
    requested = []

    def respond(request):
        requested.append(request)
        if len(requested) == 1:
            raise httpx.ConnectError("synthetic IPv6 failure", request=request)
        return httpx.Response(200)

    async def resolved(url):
        return [
            network.ipaddress.ip_address("2606:4700::1111"),
            network.ipaddress.ip_address("93.184.216.34"),
        ]

    monkeypatch.setattr(network, "resolve_public", resolved)
    monkeypatch.setattr(network.httpx, "AsyncClient",
                        lambda **kwargs: original_client(transport=httpx.MockTransport(respond), **kwargs))
    result = asyncio.run(network.inspect_redirects("https://site.example.org/"))
    assert result.status == "completed"
    assert [str(request.url) for request in requested] == [
        "https://[2606:4700::1111]/", "https://93.184.216.34/",
    ]
    assert all(request.extensions["sni_hostname"] == "site.example.org" for request in requested)


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_consumer_exception_does_not_reopen_a_delivered_response(monkeypatch, method):
    original_client = httpx.AsyncClient
    requests = []
    responses = []
    failure = httpx.ConnectError("synthetic consumer exception")

    def respond(request):
        requests.append(request)
        response = httpx.Response(200, stream=httpx.ByteStream(b"body"))
        responses.append(response)
        return response

    async def resolved(url):
        return [network.ipaddress.ip_address(value) for value in ("93.184.216.34", "93.184.216.35")]

    monkeypatch.setattr(network, "resolve_public", resolved)
    monkeypatch.setattr(network.httpx, "AsyncClient",
                        lambda **kwargs: original_client(transport=httpx.MockTransport(respond), **kwargs))

    async def verify():
        async with network.public_response(method, httpx.URL("https://site.example.org/")) as response:
            assert not response.is_closed
            raise failure

    with pytest.raises(httpx.ConnectError) as raised:
        asyncio.run(verify())
    assert raised.value is failure
    assert len(requests) == 1
    assert responses[0].is_closed


@pytest.mark.parametrize("transport_error", [httpx.ConnectError, httpx.WriteError, httpx.ReadError])
def test_post_has_one_attempt_without_transport_delivery_confirmation(monkeypatch, transport_error):
    original_client = httpx.AsyncClient
    requests = []

    def respond(request):
        requests.append(request)
        raise transport_error("synthetic transport failure")

    async def resolved(url):
        return [network.ipaddress.ip_address(value) for value in ("93.184.216.34", "93.184.216.35")]

    monkeypatch.setattr(network, "resolve_public", resolved)
    monkeypatch.setattr(network.httpx, "AsyncClient",
                        lambda **kwargs: original_client(transport=httpx.MockTransport(respond), **kwargs))

    async def verify():
        async with network.public_response("POST", httpx.URL("https://site.example.org/")):
            pytest.fail("unexpected response")

    with pytest.raises(transport_error):
        asyncio.run(verify())
    assert len(requests) == 1


def test_fallback_uses_one_budget_for_dns_and_attempts(monkeypatch):
    original_client = httpx.AsyncClient
    requests = []
    started = asyncio.Event()

    async def resolved(url):
        await asyncio.sleep(0.03)
        return [network.ipaddress.ip_address(value) for value in ("93.184.216.34", "93.184.216.35")]

    async def respond(request):
        requests.append(request)
        if len(requests) == 1:
            raise httpx.ConnectError("synthetic pre-response failure")
        started.set()
        await asyncio.Future()

    monkeypatch.setattr(network, "HTTPS_OPEN_TIMEOUT", 0.15, raising=False)
    monkeypatch.setattr(network, "resolve_public", resolved)
    monkeypatch.setattr(network.httpx, "AsyncClient",
                        lambda **kwargs: original_client(transport=httpx.MockTransport(respond), **kwargs))

    async def verify():
        async with network.public_response("HEAD", httpx.URL("https://site.example.org/")):
            pytest.fail("unexpected response")

    with pytest.raises(httpx.TimeoutException):
        asyncio.run(asyncio.wait_for(verify(), 0.75))
    assert started.is_set()
    assert len(requests) == 2


@pytest.mark.parametrize(("ipv6", "status", "attempts"), [
    ("2606:4700::1111", "completed", ["https://93.184.216.34/"]),
    ("::1", "blocked", []),
    ("::ffff:127.0.0.1", "blocked", []),
    ("::ffff:93.184.216.34", "completed", ["https://93.184.216.34/"]),
])
def test_ipv4_only_validates_all_answers_before_filtering(monkeypatch, ipv6, status, attempts):
    requested = []
    original_client = httpx.AsyncClient

    async def resolved(host, port):
        return [ipv6, "93.184.216.34"]

    def client(**kwargs):
        kwargs.setdefault("transport", httpx.MockTransport(
            lambda request: requested.append(request) or httpx.Response(200)))
        return original_client(**kwargs)

    monkeypatch.setattr(network, "resolve_addresses", resolved)
    monkeypatch.setattr(network.httpx, "AsyncClient", client)

    async def exercise():
        settings = Settings.from_env({"LINKGUARD_OFFLINE": "false", "LINKGUARD_CONNECTION_IP_FAMILIES": "ipv4"})
        app = main.create_app(settings, egress_check=lab_policy)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://127.0.0.1:8787") as auth_client:
            response = await auth_client.post("/api/analyze", json={
                "url": "https://site.example.org/", "inspect_active": True,
            })
        return response.json()

    result = asyncio.run(exercise())
    assert result["coverage"]["active"]["status"] == status
    assert [str(request.url) for request in requested] == attempts


def test_ip_literal_tls_keeps_ip_identity_without_dns_sni(monkeypatch, tmp_path, openssl_path):
    import ssl
    import subprocess

    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run([
        openssl_path, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", str(key), "-out", str(cert),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(cert, key)
    sni = []
    server_tls.set_servername_callback(lambda _sock, name, _ctx: sni.append(name))
    client_tls = ssl.create_default_context(cafile=str(cert))
    original_client = httpx.AsyncClient

    async def local_only(url):
        return [network.ipaddress.ip_address("127.0.0.1")]

    monkeypatch.setattr(network, "resolve_public", local_only)
    monkeypatch.setattr(network.httpx, "AsyncClient", lambda **kwargs: original_client(verify=client_tls, **kwargs))

    async def serve(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    async def verify():
        async with await asyncio.start_server(serve, "127.0.0.1", 0, ssl=server_tls) as server:
            port = server.sockets[0].getsockname()[1]
            async with network.public_response("HEAD", httpx.URL(f"https://127.0.0.1:{port}/")) as response:
                assert response.status_code == 200

    asyncio.run(verify())
    assert sni == [None]


def test_concurrent_identical_dns_lookups_share_one_bounded_resolution(monkeypatch):
    import threading

    calls = 0
    calls_lock = threading.Lock()
    release = threading.Event()
    entered = threading.Event()

    def answer(host, port, *_):
        nonlocal calls
        with calls_lock:
            calls += 1
        entered.set()
        assert release.wait(2)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(network.socket, "getaddrinfo", answer)
    monkeypatch.setattr(network, "DNS_SLOTS", asyncio.Semaphore(1))
    monkeypatch.setattr(network, "DNS_CACHE", network.OrderedDict())
    monkeypatch.setattr(network, "DNS_INFLIGHT", {})

    async def verify():
        lookups = [asyncio.create_task(network.resolve_addresses("site.example.org", 443)) for _ in range(8)]
        while not entered.is_set():
            await asyncio.sleep(0.001)
        await asyncio.sleep(0.02)
        release.set()
        assert await asyncio.gather(*lookups) == [["93.184.216.34"]] * 8

    asyncio.run(asyncio.wait_for(verify(), 2))


def test_cancelling_one_dns_waiter_does_not_cancel_shared_resolution(monkeypatch):
    import threading

    entered, release = threading.Event(), threading.Event()
    calls = 0

    def answer(host, port, *_):
        nonlocal calls
        calls += 1
        entered.set()
        assert release.wait(2)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(network.socket, "getaddrinfo", answer)
    monkeypatch.setattr(network, "DNS_SLOTS", asyncio.Semaphore(1))
    monkeypatch.setattr(network, "DNS_CACHE", network.OrderedDict())
    monkeypatch.setattr(network, "DNS_INFLIGHT", {})

    async def verify():
        cancelled = asyncio.create_task(network.resolve_addresses("site.example.org", 443))
        while not entered.is_set():
            await asyncio.sleep(0.001)
        survivor = asyncio.create_task(network.resolve_addresses("site.example.org", 443))
        await asyncio.sleep(0)
        cancelled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled
        try:
            for _ in range(4):
                next_waiter = asyncio.create_task(network.resolve_addresses("site.example.org", 443))
                await asyncio.sleep(0)
                if next_waiter.done():
                    await next_waiter  # Surface an early admission error in the regression.
                    pytest.fail("the shared lookup finished before its resolver")
                next_waiter.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await next_waiter
            third = asyncio.create_task(network.resolve_addresses("site.example.org", 443))
            await asyncio.sleep(0)
            assert not third.done()
        finally:
            release.set()
        assert await asyncio.gather(survivor, third) == [["93.184.216.34"]] * 2
        assert await network.resolve_addresses("site.example.org", 443) == ["93.184.216.34"]

    asyncio.run(asyncio.wait_for(verify(), 2))
    assert calls == 1


def test_distinct_dns_names_run_concurrently_with_distinct_results(monkeypatch):
    import threading

    entered, release = threading.Event(), threading.Event()
    addresses = {"one.example.org.": "93.184.216.34", "two.example.org.": "93.184.216.35"}
    calls = set()
    lock = threading.Lock()

    def answer(host, port, family, *_):
        assert family == socket.AF_UNSPEC
        with lock:
            calls.add(host)
            if calls == addresses.keys():
                entered.set()
        assert release.wait(2)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (addresses[host], port))]

    monkeypatch.setattr(network.socket, "getaddrinfo", answer)
    monkeypatch.setattr(network, "DNS_SLOTS", asyncio.Semaphore(2))
    monkeypatch.setattr(network, "DNS_CACHE", network.OrderedDict())
    monkeypatch.setattr(network, "DNS_INFLIGHT", {})

    async def verify():
        first = asyncio.create_task(network.resolve_addresses("one.example.org", 443))
        second = asyncio.create_task(network.resolve_addresses("two.example.org", 443))
        try:
            while not entered.is_set():
                await asyncio.sleep(0.001)
        finally:
            release.set()
        assert await asyncio.gather(first, second) == [["93.184.216.34"], ["93.184.216.35"]]

    asyncio.run(asyncio.wait_for(verify(), 2))


def test_rdap_redirect_preserves_object_path_and_validates_new_authority(monkeypatch):
    import json
    from app import rdap

    class Body(httpx.AsyncByteStream):
        async def __aiter__(self):
            payload = {"objectClassName":"domain","ldhName":"example.org","rdapConformance":["rdap_level_0"],
                       "events":[{"eventAction":"registration","eventDate":"2000-01-01T00:00:00Z"}]}
            yield json.dumps(payload).encode()

    requested = []
    monkeypatch.setattr(rdap, "CACHE", rdap.OrderedDict())
    monkeypatch.setattr(rdap, "COOLDOWN", rdap.OrderedDict())
    monkeypatch.setattr(rdap, "endpoints", lambda domain, now: (
        httpx.URL("https://rdap.example.org/domain/" + domain),
        httpx.URL("https://registry.example.net/domain/" + domain),
    ))

    @asynccontextmanager
    async def request(method, url, *, headers):
        requested.append(str(url))
        if len(requested) == 1:
            yield httpx.Response(302, headers={"location":"https://registry.example.net/domain/example.org"})
        else:
            yield httpx.Response(200, headers={"content-type":"application/rdap+json"}, stream=Body())

    monkeypatch.setattr(rdap, "public_response", request)
    result = asyncio.run(rdap.lookup_rdap("www.example.org"))
    assert result["status"] == "completed"
    assert requested == ["https://rdap.example.org/domain/example.org",
                         "https://registry.example.net/domain/example.org"]


def test_rdap_rejects_redirect_that_changes_object_or_credentials():
    from app import rdap

    current = httpx.URL("https://rdap.example.org/domain/example.org")
    approved = (current, httpx.URL("https://other.example.net/domain/example.org"))
    with pytest.raises(network.PolicyError):
        rdap.redirect_target("https://other.example.net/domain/other.org", approved, {current})
    with pytest.raises(network.PolicyError):
        rdap.redirect_target("https://user@other.example.net/domain/example.org", approved, {current})


def test_bootstrap_update_validates_operator_supplied_iana_file(tmp_path):
    import hashlib
    import json
    import subprocess
    from datetime import datetime, timedelta, timezone

    payload = json.dumps({
        "description": "IANA RDAP DNS test fixture",
        "publication": (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds"),
        "version": "1.0",
        "services": [
            [[f"tld{index}"], [f"https://registry{index}.example.org/rdap/"]] for index in range(100)
        ] + [[["com"], ["https://rdap.verisign.com/com/v1/"]],
             [["org"], ["https://rdap.publicinterestregistry.org/rdap/"]],
             [["io"], ["https://rdap.identitydigital.services/rdap/"]]],
    }).encode()
    source = tmp_path / "iana.json"
    target = tmp_path / "runtime.json"
    source.write_bytes(payload)
    result = subprocess.run([
        sys.executable, "deploy/update_bootstrap.py", "--source", str(source),
        "--digest", hashlib.sha256(payload).hexdigest(), "--target", str(target), "--dry-run",
    ], check=True, capture_output=True, text=True, timeout=10)
    assert "103 serviços" in result.stdout
    bad = json.loads(payload)
    bad["services"][0][1] = ["file:///etc/passwd"]
    source.write_bytes(json.dumps(bad).encode())
    rejected = subprocess.run([
        sys.executable, "deploy/update_bootstrap.py", "--source", str(source),
        "--digest", hashlib.sha256(source.read_bytes()).hexdigest(), "--target", str(target), "--dry-run",
    ], capture_output=True, text=True, timeout=10)
    assert rejected.returncode != 0
    assert "Esquema de autoridade RDAP inesperado" in rejected.stderr
    assert not target.exists()


def test_provider_rate_limits_are_scoped_and_submission_is_not_result(monkeypatch):
    from app import providers

    calls = []

    @asynccontextmanager
    async def limited(method, url, **kwargs):
        calls.append(str(url))
        yield httpx.Response(429, headers={"retry-after":"15"}, request=httpx.Request(method, url))

    providers.PROVIDER_COOLDOWN.clear()
    monkeypatch.setattr(providers, "public_response", limited)
    monkeypatch.setattr(providers, "provider_key", lambda provider: "synthetic-placeholder")
    async def approved_origin(url):
        return None

    monkeypatch.setattr(providers, "resolve_public", approved_origin)
    outcome = {"lookup":providers.state("pending"), "submission":providers.state("pending")}
    asyncio.run(providers.analyze_provider("virustotal", httpx.URL("https://site.example.org/"), outcome))
    assert len(calls) == 1
    assert outcome["lookup"]["status"] == "unavailable"
    assert outcome["lookup"]["retry_after"] == 15
    assert outcome["submission"]["status"] == "blocked"
    assert providers.provider_limited("virustotal", "lookup")["status"] == "unavailable"
    assert providers.provider_limited("urlscan", "lookup") is None
    assert providers.provider_limited("virustotal", "submission") is None

    result = asyncio.run(analyze({"url": "https://site.example.org/", "submit_urlscan": True})).json()
    assert result["coverage"]["urlscan"]["submission"]["status"] == "blocked"
    assert result["coverage"]["urlscan"]["submission"]["result_obtained"] is False
    assert result["verdict"]["level"] == "INCONCLUSIVO"
    assert len(calls) == 1
    providers.PROVIDER_COOLDOWN.clear()


@pytest.mark.parametrize(("rdap_transport", "rdap_status", "level", "recent_signal"), [
    (None, "unavailable", "INCONCLUSIVO", False),
    ("2026-12-05T00:00:00Z", "completed", "INCONCLUSIVO", True),
    ("2025-01-01T00:00:00Z", "completed", "SEM INDÍCIOS", False),
], indirect=["rdap_transport"])
def test_requested_rdap_coverage_is_contextual(
        favorable_reputation, rdap_transport, rdap_status, level, recent_signal):
    result = asyncio.run(analyze({
        "url": "https://site.example.org/", "lookup_virustotal": True, "lookup_rdap": True,
    })).json()

    assert result["coverage"]["rdap"]["status"] == rdap_status
    assert result["verdict"]["level"] == level
    assert any(signal["source"] == "rdap" for signal in result["signals"]) is recent_signal


def test_rdap_snapshot_uses_operator_approved_digest(monkeypatch):
    import hashlib
    from app import rdap

    digest = hashlib.sha256((rdap.DATA / "rdap-dns.json").read_bytes()).hexdigest()
    rdap.catalog.cache_clear()
    monkeypatch.setenv("LINKGUARD_RDAP_SNAPSHOT_SHA256", "0" * 64)
    with pytest.raises(ValueError, match="Snapshot RDAP inválido"):
        rdap.catalog()
    rdap.catalog.cache_clear()
    monkeypatch.setenv("LINKGUARD_RDAP_SNAPSHOT_SHA256", digest)
    published, services = rdap.catalog()
    assert published.isoformat() == "2026-11-20T23:00:03+00:00"
    assert services["com"][0].startswith("https://")
    rdap.catalog.cache_clear()
