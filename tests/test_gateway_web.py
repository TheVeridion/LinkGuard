import asyncio
import json
import os
import secrets

import httpx

from app import gateway, gateway_web, main, providers
from app.security import Settings
from gateway_fixtures import FINAL, INITIAL


async def ready():
    return True


def authority_settings(token):
    return Settings.from_env({
        "LINKGUARD_MODE": "shared", "LINKGUARD_BIND": "127.0.0.1",
        "LINKGUARD_SHARED_ORIGIN": "https://consent.example.org", "LINKGUARD_TRUSTED_PROXY": "127.0.0.1",
        "LINKGUARD_ANALYSIS_TOKEN": "a" * 43, "LINKGUARD_EXTERNAL_TOKEN": token, "LINKGUARD_OFFLINE": "false",
    })


def test_web_authority_issues_only_to_backend_and_requires_origin(monkeypatch):
    async def trial():
        token = "b" * 43
        settings = authority_settings(token)
        config = {role: {"key": secrets.token_hex(32), "generation": secrets.token_hex(16)}
                  for role in ("navigation", "history")}
        observed = []

        async def backend(request):
            observed.append(json.loads(request.content))
            return httpx.Response(200, headers={"content-type": "application/json"},
                                  stream=httpx.ByteStream(b'{"ok":true}'))

        monkeypatch.setattr(gateway_web.httpx, "AsyncHTTPTransport", lambda **kw: httpx.MockTransport(backend))
        authority = gateway_web.create_authority(settings, backend_socket="unused.sock", backend_host="127.0.0.1:18787",
                                                 key_config=lambda: config, ready=ready)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=authority), base_url=settings.origin) as browser:
            body = {"url": INITIAL, "inspect_active": True, "lookup_virustotal": True, "reputation_target": "final"}
            headers = {"Authorization": f"Bearer {token}"}
            assert (await browser.post("/api/analyze", json=body, headers=headers)).status_code == 403
            assert not observed
            headers["Origin"] = settings.origin
            response = await browser.post("/api/analyze", json=body, headers=headers)
            assert response.json() == {"ok": True}
            assert len(observed) == 1 and set(observed[0]["gateway_consent"]["mandates"]) == {"expand_url", "vt_history"}
            assert "mandates" not in response.text

    asyncio.run(trial())


def test_final_grant_requires_same_observed_terminal_and_session(tmp_path, monkeypatch):
    async def trial():
        key, receipt_key = secrets.token_bytes(32), secrets.token_bytes(32)
        worker = gateway.Worker("history", key, receipt_key, os.getuid(), ready)
        config = {"history": {"key": key.hex(), "generation": worker.generation}}
        request = main.AnalyzeRequest(url=INITIAL, inspect_active=True, lookup_virustotal=True, reputation_target="final")
        ops = gateway_web.operations_for(request, "1" * 32)
        plan = next(op for op in ops if op.operation == "vt_history")
        from app.gateway_authority import authorize
        consent = authorize([plan], config, lambda _: True, observed_terminal=True)
        op = plan.model_copy(update={"subject": FINAL})
        token = consent.mandates["vt_history"]
        terminal = gateway.terminal_receipt(receipt_key, op.session, INITIAL, FINAL)
        calls = []

        async def provider(name, url, coverage):
            calls.append(str(url))
            coverage["lookup"].update(status="no_data")

        monkeypatch.setattr(providers, "provider_key", lambda name: "fixture-key")
        monkeypatch.setattr(providers, "analyze_provider", provider)
        path = tmp_path / "history.sock"
        async with worker.listen(path):
            client = gateway.Client(path, path, os.getuid(), os.getuid())
            assert (await client.call(op, token))["reason"] == "consent"
            wrong = op.model_copy(update={"subject": "https://other.example.net/"})
            assert (await client.call(wrong, token, receipt=terminal))["reason"] == "consent"
            wrong = op.model_copy(update={"session": "2" * 32})
            assert (await client.call(wrong, token, receipt=terminal))["reason"] == "consent"
            assert not calls and not worker.quota.windows["vt_lookup"][0][2]
            assert (await client.call(op, token, receipt=terminal))["status"] == "no_data"
            assert calls == [FINAL] and len(worker.quota.windows["vt_lookup"][0][2]) == 1

    asyncio.run(trial())


def test_missing_provider_key_preserves_history_quota(monkeypatch):
    async def trial():
        worker = gateway.Worker("history", secrets.token_bytes(32), secrets.token_bytes(32), os.getuid(), ready)
        monkeypatch.setattr(providers, "provider_key", lambda name: "")
        for name in ("vt_history", "urlscan_history"):
            op = gateway.Operation(operation=name, session=secrets.token_hex(16), subject=FINAL)
            frame = gateway.Envelope(version=1, operation=op, mandate=gateway.issue(worker.key, worker.generation, op))
            data = gateway.encode(frame.model_dump())
            reader = asyncio.StreamReader()
            reader.feed_data(len(data).to_bytes(4, "big") + data)
            outcome = await worker.serve_request(reader, None)
            assert outcome["reason"] == "provider_configuration"
            for counter in gateway.COSTS[name]:
                assert all(not window[2] for window in worker.quota.windows[counter]), counter

    asyncio.run(trial())
