import asyncio
import json
import socket
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from types import SimpleNamespace

import httpx
import pytest

from app import main, network, providers
from app.security import Quota, Settings


SETTINGS = Settings.from_env({"LINKGUARD_OFFLINE": "false"})
ORIGIN = "https://site.example.org/"


async def lab_policy():
    return True


async def request(app, **options):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="http://127.0.0.1:8787") as client:
        return await client.post("/api/analyze", json={"url": ORIGIN, **options})


def json_response(method, url, payload, status=200):
    return httpx.Response(status, request=httpx.Request(method, url), headers={"content-type": "application/json"},
                          stream=httpx.ByteStream(json.dumps(payload).encode()))


def test_packaged_profile_keeps_online_on_hold_even_with_an_egress_proof(monkeypatch):
    async def local_inspection(url):
        return url, []

    monkeypatch.setattr(main, "host_egress_available", lab_policy)
    monkeypatch.setattr(main, "resolve_redirects", local_inspection)
    result = asyncio.run(request(main.create_app(SETTINGS), inspect_active=True)).json()

    assert result["coverage"]["active"]["status"] == "unavailable"
    assert result["coverage"]["active"]["reason"] == "online_release_hold"


@pytest.mark.parametrize("provider", ["virustotal", "urlscan"])
def test_submission_flags_do_not_disclose_the_origin_in_lab(monkeypatch, provider):
    calls = []

    async def approved(url):
        return []

    @asynccontextmanager
    async def transport(method, url, **kwargs):
        calls.append(method)
        result = ({"data": {"type": "analysis", "id": "synthetic"}} if provider == "virustotal"
                  else {"uuid": "00000000-0000-4000-8000-000000000001", "visibility": "private"})
        yield json_response(method, url, result)

    monkeypatch.setattr(providers, "provider_key", lambda name: "synthetic")
    monkeypatch.setattr(providers, "resolve_public", approved)
    monkeypatch.setattr(providers, "public_response", transport)
    result = asyncio.run(request(main.create_app(SETTINGS, egress_check=lab_policy),
                                 **{f"submit_{provider}": True})).json()

    assert result["coverage"][provider]["submission"]["status"] == "blocked"
    assert result["coverage"][provider]["submission"]["result_obtained"] is False
    assert result["verdict"]["level"] == "INCONCLUSIVO"
    assert not calls


def test_invalid_key_does_not_spend_lookup_budget(monkeypatch):
    quota = Quota({"vt_lookup": ((1, 300),), "vt_total": ((1, 300),)}, clock=lambda: 10)
    app = main.create_app(SETTINGS, quota=quota, egress_check=lab_policy)
    key = ""

    async def approved(url):
        return []

    @asynccontextmanager
    async def transport(method, url, **kwargs):
        yield json_response(method, url, {"error": {"code": "NotFoundError"}}, 404)

    monkeypatch.setattr(providers, "provider_key", lambda name: key)
    monkeypatch.setattr(providers, "resolve_public", approved)
    monkeypatch.setattr(providers, "public_response", transport)

    async def exercise():
        nonlocal key
        invalid = await request(app, lookup_virustotal=True)
        assert invalid.json()["coverage"]["virustotal"]["lookup"]["reason"] == "provider_configuration"
        key = "synthetic"
        valid = await request(app, lookup_virustotal=True)
        assert valid.json()["coverage"]["virustotal"]["lookup"]["status"] == "not_found"
        limited = await request(app, lookup_virustotal=True)
        assert limited.status_code == 429 and limited.headers["retry-after"] == "300"

    asyncio.run(exercise())


@pytest.mark.parametrize("protected", [False, True])
def test_historical_lookup_can_search_a_public_name_without_dns_records(monkeypatch, protected):
    calls = []

    def resolve(host, port, *_):
        assert (host, port) == ("site.example.org.", 443)
        if protected:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
        raise socket.gaierror(socket.EAI_NONAME, "synthetic DNS absence")

    @asynccontextmanager
    async def transport(method, url, **kwargs):
        assert method == "GET" and url.host == "urlscan.io"
        calls.append(url.path)
        yield json_response(method, url, {"results": [], "total": 0})

    monkeypatch.setattr(network.socket, "getaddrinfo", resolve)
    monkeypatch.setattr(network, "DNS_CACHE", network.OrderedDict())
    monkeypatch.setattr(providers, "provider_key", lambda name: "synthetic")
    monkeypatch.setattr(providers, "public_response", transport)
    result = asyncio.run(request(main.create_app(SETTINGS, egress_check=lab_policy), lookup_urlscan=True)).json()

    lookup = result["coverage"]["urlscan"]["lookup"]
    assert lookup["status"] == ("blocked" if protected else "not_found")
    assert calls == ([] if protected else ["/api/v1/search/"])
    assert result["verdict"]["level"] == "INCONCLUSIVO"


def test_secret_file_accepts_one_crlf_and_rejects_multiple_terminators(tmp_path, monkeypatch):
    monkeypatch.setattr(providers, "SECRETS_DIRECTORY", tmp_path)
    secret = tmp_path / "urlscan"
    secret.write_bytes(b"synthetic\r\n")
    assert providers.provider_key("urlscan") == "synthetic"
    secret.write_bytes(b"synthetic\r")
    assert providers.provider_key("urlscan") == ""
    secret.write_bytes(b"synthetic\n\r\n")
    assert providers.provider_key("urlscan") == ""


def test_retry_after_http_date_is_scoped_and_releases_the_lookup(monkeypatch):
    now = [10.0]
    monkeypatch.setattr(providers, "time", SimpleNamespace(monotonic=lambda: now[0]))
    retry = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=90), usegmt=True)
    response = httpx.Response(429, headers={"retry-after": retry})
    providers.provider_cooldown("urlscan", "lookup", response)

    blocked = providers.provider_limited("urlscan", "lookup")
    assert 88 <= blocked["retry_after"] <= 90
    assert providers.provider_limited("urlscan", "submission") is None
    assert providers.provider_limited("virustotal", "lookup") is None
    now[0] += 91
    assert providers.provider_limited("urlscan", "lookup") is None


def test_final_target_quota_is_reserved_even_if_terminal_remains_unknown(monkeypatch):
    quota = Quota({"urlscan_lookup": ((2, 300),)}, clock=lambda: 10)
    app = main.create_app(SETTINGS, quota=quota, egress_check=lab_policy)

    @asynccontextmanager
    async def inspection(method, url):
        yield httpx.Response(503)

    @asynccontextmanager
    async def no_provider_call(*args, **kwargs):
        pytest.fail("The provider must not receive an unknown terminal origin")
        yield

    monkeypatch.setattr(network, "public_response", inspection)
    monkeypatch.setattr(providers, "provider_key", lambda _: "synthetic")
    monkeypatch.setattr(providers, "public_response", no_provider_call)

    async def exercise():
        options = {"inspect_active": True, "lookup_urlscan": True, "reputation_target": "final"}
        first = await request(app, **options)
        assert first.json()["coverage"]["urlscan"]["lookup"]["reason"] == "destination_unknown"
        second = await request(app, **options)
        assert second.status_code == 429 and second.headers["retry-after"] == "300"

    asyncio.run(exercise())


def test_urlscan_retrieves_only_newest_exact_history_match(monkeypatch):
    first = "00000000-0000-4000-8000-000000000001"
    second = "00000000-0000-4000-8000-000000000002"
    calls = []

    async def public_address(url):
        return []

    @asynccontextmanager
    async def transport(method, url, **kwargs):
        calls.append(url.path)
        if url.path.endswith("/search/"):
            payload = {"results": [
                {"task": {"uuid": second, "url": ORIGIN + "other-path"}},
                {"task": {"uuid": first, "url": ORIGIN, "time": "2020-01-01T00:00:00Z"}},
                {"task": {"uuid": second, "url": ORIGIN, "time": "2020-01-02T00:00:00Z"}},
            ]}
        else:
            assert url.path.endswith(f"/{second}/")
            payload = {"task": {"uuid": second, "url": ORIGIN}, "page": {"url": ORIGIN}}
        yield json_response(method, url, payload)

    monkeypatch.setattr(providers, "provider_key", lambda _: "synthetic")
    monkeypatch.setattr(providers, "resolve_public", public_address)
    monkeypatch.setattr(providers, "public_response", transport)
    result = asyncio.run(request(main.create_app(SETTINGS, egress_check=lab_policy), lookup_urlscan=True)).json()

    lookup = result["coverage"]["urlscan"]["lookup"]
    assert lookup["status"] == "no_data" and lookup["result_obtained"] is False
    assert result["verdict"]["level"] == "INCONCLUSIVO"
    assert calls == ["/api/v1/search/", f"/api/v1/result/{second}/"]


def test_recent_neutral_urlscan_report_is_not_a_favorable_verdict(monkeypatch):
    task = {"url": ORIGIN, "uuid": "00000000-0000-4000-8000-000000000001",
            "time": datetime.now(timezone.utc).isoformat()}

    async def approved(url):
        return []

    @asynccontextmanager
    async def transport(method, url, **kwargs):
        row = {"task": task, "page": {"url": ORIGIN},
               "verdicts": {"overall": {"malicious": False, "score": 0}}}
        yield json_response(method, url, {"results": [row]} if url.path.endswith("/search/") else row)

    monkeypatch.setattr(providers, "provider_key", lambda _: "synthetic")
    monkeypatch.setattr(providers, "resolve_public", approved)
    monkeypatch.setattr(providers, "public_response", transport)
    result = asyncio.run(request(main.create_app(SETTINGS, egress_check=lab_policy), lookup_urlscan=True)).json()
    item = result["coverage"]["urlscan"]["lookup"]
    assert item["consulted_origin"] == ORIGIN and item["freshness"] == "recent" and item["score"] == 0
    assert item["status"] == "no_data" and item["result_obtained"] is False
    assert result["verdict"]["level"] == "INCONCLUSIVO"


def test_provider_http_status_without_error_content_or_identifier():
    async def fixture(origin, key):
        request = httpx.Request("GET", "https://provider.invalid/private", headers={"api-key": key})
        httpx.Response(403, request=request, content=b"private provider message").raise_for_status()

    result = asyncio.run(providers.provider_operation(fixture, ORIGIN, "synthetic"))
    assert result["status"] == "unavailable" and result["http_status"] == 403
    assert "private" not in str(result) and "synthetic" not in str(result)


def test_urlscan_requires_key_and_sends_only_origin(monkeypatch):
    calls = []

    async def approved(url):
        return []

    @asynccontextmanager
    async def transport(method, url, **kwargs):
        calls.append((method, str(url), kwargs))
        yield json_response(method, url, {"results": [], "total": 0})

    monkeypatch.setattr(providers, "provider_key", lambda provider: "")
    monkeypatch.setattr(providers, "resolve_public", approved)
    monkeypatch.setattr(providers, "public_response", transport)

    async def lookup():
        result = {"lookup": {"status": "pending"}, "submission": {"status": "not_requested"}}
        await providers.analyze_provider("urlscan", httpx.URL(ORIGIN + "private?q=synthetic"), result)
        return result["lookup"]

    assert asyncio.run(lookup())["reason"] == "provider_configuration"
    assert not calls
    monkeypatch.setattr(providers, "provider_key", lambda provider: "synthetic")
    assert asyncio.run(lookup())["status"] == "not_found"
    assert calls == [("GET", providers.URLSCAN + "/search/", {
        "headers": {"api-key": "synthetic"}, "params": {"q": f'task.url.keyword:"{ORIGIN}"', "size": 3},
    })]
