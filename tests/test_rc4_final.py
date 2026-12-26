import asyncio
import json
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app import main, providers
from app.security import ConfigError, Settings


@pytest.mark.parametrize(("env", "offline"), [
    ({}, True),
    ({"LINKGUARD_OFFLINE": "true"}, True),
    ({"LINKGUARD_OFFLINE": "false"}, False),
])
def test_online_requires_explicit_configuration(env, offline):
    assert Settings.from_env(env).offline is offline


@pytest.mark.parametrize("value", ["", "False"])
def test_invalid_offline_setting_is_rejected(value):
    with pytest.raises(ConfigError, match="LINKGUARD_OFFLINE"):
        Settings.from_env({"LINKGUARD_OFFLINE": value})


def test_direct_settings_default_offline():
    assert Settings("local", "127.0.0.1", 8787).offline is True


def test_default_profile_blocks_network_operations(monkeypatch):
    monkeypatch.delenv("LINKGUARD_OFFLINE", raising=False)

    async def unexpected(*args, **kwargs):
        pytest.fail("default profile attempted a network operation")

    monkeypatch.setattr(main, "resolve_redirects", unexpected)
    monkeypatch.setattr(main, "analyze_provider", unexpected)

    async def request():
        app = main.create_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://127.0.0.1:8787") as client:
            return await client.post("/api/analyze", json={
                "url": "https://site.example.org/",
                "inspect_active": True,
                "lookup_virustotal": True,
                "lookup_urlscan": True,
            })

    reply = asyncio.run(request())
    assert reply.status_code == 200
    result = reply.json()
    assert result["coverage"]["passive"]["status"] == "completed"
    assert result["coverage"]["active"]["status"] == "unavailable"
    for name in ("virustotal", "urlscan"):
        assert result["coverage"][name]["lookup"]["status"] == "unavailable"
    assert result["verdict"]["level"] == "INCONCLUSIVO"


class JSONStream(httpx.AsyncByteStream):
    def __init__(self, payload):
        self.payload = payload

    async def __aiter__(self):
        yield json.dumps(self.payload).encode()


@pytest.mark.parametrize("provider", ["virustotal", "urlscan"])
@pytest.mark.parametrize(("date", "has_indicators", "freshness", "status", "verdict"), [
    ("recent", False, "recent", "no_indicators", "SEM INDÍCIOS"),
    ("stale", False, "stale", "no_data", "INCONCLUSIVO"),
    ("missing", False, "unknown", "no_data", "INCONCLUSIVO"),
    ("invalid", False, "unknown", "no_data", "INCONCLUSIVO"),
    ("future", False, "unknown", "no_data", "INCONCLUSIVO"),
    ("missing", True, "unknown", "indicators", "CAUTELA"),
])
def test_provider_requires_recent_negative_evidence(monkeypatch, provider, date, has_indicators,
                                                    freshness, status, verdict):
    origin = "https://site.example.org/"
    now = datetime.now(timezone.utc)
    dates = {
        "recent": now - timedelta(days=1),
        "stale": now - timedelta(days=31),
        "future": now + timedelta(days=1),
    }
    counts = {"harmless": 5, "suspicious": 0, "malicious": int(has_indicators)}
    score = 10 if has_indicators else -10
    stamp = dates[date].isoformat() if date in dates else "invalid-date"
    if provider == "virustotal":
        attributes = {"url": origin, "last_analysis_stats": counts}
        if date != "missing":
            attributes["last_analysis_date"] = int(dates[date].timestamp()) if date in dates else stamp
        replies = [{"data": {"id": "a" * 64, "type": "url", "attributes": attributes}}]
    else:
        task = {"uuid": "00000000-0000-4000-8000-000000000001", "url": origin}
        detail = {**task, **({"time": stamp} if date != "missing" else {})}
        replies = [{"results": [{"task": task}]}, {
            "task": detail, "page": {"url": origin},
            "verdicts": {"overall": {"malicious": False, "score": score}},
        }]

    @asynccontextmanager
    async def response(method, url, **kwargs):
        result = httpx.Response(200, request=httpx.Request(method, url),
                                headers={"content-type": "application/json"}, stream=JSONStream(replies.pop(0)))
        try:
            yield result
        finally:
            await result.aclose()

    monkeypatch.setattr(providers, "public_response", response)
    monkeypatch.setattr(providers, "provider_key", lambda name: "synthetic")

    async def approved(_):
        return []

    async def allowed():
        return True

    monkeypatch.setattr(providers, "resolve_public", approved)

    async def analyze():
        app = main.create_app(Settings.from_env({"LINKGUARD_OFFLINE": "false"}), egress_check=allowed)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://127.0.0.1:8787") as client:
            return await client.post("/api/analyze", json={"url": origin, f"lookup_{provider}": True})

    reply = asyncio.run(analyze()).json()
    result = reply["coverage"][provider]["lookup"]
    assert not replies
    assert result["freshness"] == freshness
    assert ("analyzed_at" in result) is (freshness != "unknown")
    if provider == "virustotal":
        assert result["counts"] == counts
    else:
        assert result["score"] == score
    assert result["status"] == status
    assert reply["verdict"]["level"] == verdict
