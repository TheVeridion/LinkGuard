"""Synthetic redirect, historical responses and RDAP shared by the gateway tests."""

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import json

import httpx

from app import network, providers, rdap


INITIAL = "https://short.example.org/path"
FINAL = "https://terminal.example.net/"
SESSION = "a" * 32


def json_fixture(method, url, payload, media="application/json"):
    return httpx.Response(200, request=httpx.Request(method, url), headers={"content-type": media},
                          stream=httpx.ByteStream(json.dumps(payload).encode()))


def install_fixtures(setattr_fn, history_calls, credentials=("fixture-vt", "fixture-us")):
    @asynccontextmanager
    async def transport(method, url, **kwargs):
        await network.require_egress()
        if url.host == "short.example.org":
            yield httpx.Response(302, headers={"location": FINAL})
        else:
            assert url.host == "terminal.example.net"
            yield httpx.Response(200)

    async def resolve(url):
        assert str(url) == FINAL
        return []

    scan = "11111111-1111-1111-1111-111111111111"
    today = datetime.now(timezone.utc)
    scan_task = {"url": FINAL, "uuid": scan, "time": today.isoformat()}

    @asynccontextmanager
    async def history(method, url, **options):
        await network.require_egress()
        assert method == "GET"
        history_calls.append(url.path)
        if url.host == "www.virustotal.com":
            assert options["headers"] == {"x-apikey": credentials[0]}
            report = {"data": {"type": "url", "id": "1" * 64, "attributes": {
                "url": FINAL, "last_analysis_date": int(today.timestamp()),
                "last_analysis_stats": {"malicious": 2, "suspicious": 0, "harmless": 1},
            }}}
        elif url.path == "/api/v1/search/":
            assert options["headers"] == {"api-key": credentials[1]}
            assert options["params"]["q"] == f'task.url.keyword:"{FINAL}"'
            report = {"results": [{"task": scan_task}]}
        else:
            assert url.host == "urlscan.io" and url.path == f"/api/v1/result/{scan}/"
            report = {"task": scan_task, "verdicts": {"overall": {"malicious": True, "score": 50}}}
        yield json_fixture(method, url, report)

    @asynccontextmanager
    async def registration(method, url, **options):
        await network.require_egress()
        assert method == "GET" and url.path == "/domain/example.net"
        assert options["headers"] == {"accept": "application/rdap+json"}
        payload = {"objectClassName": "domain", "ldhName": "example.net", "rdapConformance": ["rdap_level_0"],
                   "events": [{"eventAction": "registration", "eventDate": (today - timedelta(days=2)).isoformat()}]}
        yield json_fixture(method, url, payload, "application/rdap+json")

    setattr_fn(network, "public_response", transport)
    setattr_fn(providers, "resolve_public", resolve)
    setattr_fn(providers, "public_response", history)
    setattr_fn(rdap, "CACHE", rdap.OrderedDict())
    setattr_fn(rdap, "endpoints", lambda domain, now: (httpx.URL(f"https://registry.example.net/domain/{domain}"),))
    setattr_fn(rdap, "public_response", registration)
    return transport
