"""Exercise the RC5 profile through actual Unix sockets and synthetic upstreams."""

import asyncio
from contextlib import asynccontextmanager
import hashlib
import os
import secrets

import httpx
import pytest

from app import gateway, gateway_authority, main, network, providers
from app.security import Settings
from gateway_fixtures import FINAL, INITIAL, SESSION, install_fixtures


def operation(name="expand_url", subject=INITIAL, **kwargs):
    return gateway.Operation(operation=name, subject=subject, session=SESSION, **kwargs)


async def yes():
    return True


def test_mandate_binds_operation_session_options_and_generation():
    key = secrets.token_bytes(32)
    worker = gateway.Worker("navigation", key, secrets.token_bytes(32), os.getuid(), yes)
    request = operation()
    token = gateway.issue(key, worker.generation, request)
    variants = [request.model_copy(update=update) for update in (
        {"subject": FINAL}, {"session": "b" * 32}, {"confirm_sensitive": True}, {"budget_ms": 1},
    )]
    for modified in variants:
        assert not worker.redeem(modified, token)
    restarted = gateway.Worker("navigation", key, secrets.token_bytes(32), os.getuid(), yes)
    assert not restarted.redeem(request, token)
    assert worker.redeem(request, token)
    assert not worker.redeem(request, token)


def test_redeemed_mandate_stays_invalid_after_wall_clock_rollback(monkeypatch):
    clock = 1_000_000
    monkeypatch.setattr(gateway.time, "time", lambda: clock)
    key = secrets.token_bytes(32)
    worker = gateway.Worker("navigation", key, secrets.token_bytes(32), os.getuid(), yes)
    request = operation()
    old = gateway.issue(key, worker.generation, request)
    assert worker.redeem(request, old)
    clock += gateway.TTL + 1
    assert worker.redeem(request, gateway.issue(key, worker.generation, request))
    clock -= gateway.TTL + 1
    assert not worker.redeem(request, old)


@pytest.mark.parametrize("body", [
    {"operation": "proxy"}, {"method": "POST"},
    {"method": "GET"}, {"query_origins": ["https://terminal.example.net/?secret=1"]},
    {"subject": "https://a:b@short.example.org/"}, {"budget_ms": 8001},
])
def test_closed_operation_schema(body):
    with pytest.raises(ValueError):
        gateway.Operation.model_validate({"operation": "expand_url", "subject": INITIAL, "session": SESSION, **body})


def test_worker_pipeline_honors_consent_and_partial_evidence(tmp_path, monkeypatch):
    async def trial():
        nav_key, intel_key, receipt_key = (secrets.token_bytes(32) for _ in range(3))
        nav = gateway.Worker("navigation", nav_key, receipt_key, os.getuid(), yes)
        intel = gateway.Worker("history", intel_key, receipt_key, os.getuid(), yes)
        history_calls = []

        transport = install_fixtures(monkeypatch.setattr, history_calls)
        monkeypatch.setattr(providers, "provider_key", lambda name: "fixture-vt" if name == "virustotal" else "fixture-us")

        target_digest = hashlib.sha256(INITIAL.encode()).hexdigest()
        rdap_op = operation("rdap_lookup", FINAL, scope="final", source_digest=target_digest)
        vt_op = operation("vt_history", FINAL, scope="final", source_digest=target_digest)
        us_op = operation("urlscan_history", FINAL, scope="final", source_digest=target_digest)
        nav_path, intel_path = tmp_path / "nav.sock", tmp_path / "intel.sock"
        async with nav.listen(nav_path), intel.listen(intel_path):
            client = gateway.Client(nav_path, intel_path, os.getuid(), os.getuid())
            direct = await client.call(vt_op, gateway.issue(intel_key, intel.generation, vt_op))
            assert direct["reason"] == "consent"
            app = main.create_app(
                Settings.from_env({"LINKGUARD_OFFLINE": "false"}), egress_check=yes, laboratory_gateway=client,
            )
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8787") as http:
                response = await http.post("/api/analyze", json={
                    "url": INITIAL, "inspect_active": True, "lookup_virustotal": True, "lookup_urlscan": True,
                    "lookup_rdap": True, "reputation_target": "final", "rdap_target": "final",
                    "gateway_consent": {"session": SESSION, "mandates": {
                        "expand_url": gateway.issue(nav_key, nav.generation, operation()),
                        "rdap_lookup": gateway.issue(nav_key, nav.generation, rdap_op),
                        "vt_history": gateway.issue(intel_key, intel.generation, vt_op),
                        "urlscan_history": gateway.issue(intel_key, intel.generation, us_op),
                    }},
                })
                result = response.json()
                assert response.status_code == 200, result
                assert result["final_url"] == FINAL
                assert len(result["redirects"]) == 2
                assert result["coverage"]["rdap"]["status"] == "completed", result["coverage"]
                assert result["coverage"]["virustotal"]["lookup"]["consulted_origin"] == FINAL
                assert result["coverage"]["urlscan"]["lookup"]["consulted_origin"] == FINAL
                assert len(history_calls) == 3

                async def delay(method, url, **kwargs):
                    if url.host == "terminal.example.net":
                        await asyncio.sleep(5)
                    return transport(method, url, **kwargs)

                @asynccontextmanager
                async def delayed(*args, **kwargs):
                    async with await delay(*args, **kwargs) as response:
                        yield response

                monkeypatch.setattr(network, "public_response", delayed)
                monkeypatch.setattr(main, "ANALYSIS_TIMEOUT", 0.2)
                incomplete = await http.post("/api/analyze", json={
                    "url": INITIAL, "inspect_active": True, "gateway_consent": {"session": SESSION, "mandates": {
                        "expand_url": gateway.issue(nav_key, nav.generation, operation()),
                    }},
                })
                assert incomplete.status_code == 504
                body = incomplete.json()
                assert body["coverage"]["active"]["status"] == "partial"
                assert len(body["coverage"]["active"]["observed_chain"]) == 1
                assert body["verdict"]["level"] != "SEM INDÍCIOS"

    asyncio.run(trial())


def test_worker_rejects_oversize_wrong_peer_and_cancels(tmp_path, monkeypatch):
    async def trial():
        started, cancelled = asyncio.Event(), asyncio.Event()

        @asynccontextmanager
        async def upstream(*args, **options):
            started.set()
            try:
                await asyncio.sleep(5)
                yield httpx.Response(200)
            finally:
                cancelled.set()

        monkeypatch.setattr(network, "public_response", upstream)
        key = secrets.token_bytes(32)
        receipt_key = secrets.token_bytes(32)
        worker = gateway.Worker("navigation", key, receipt_key, os.getuid(), yes)
        wrong = gateway.Worker("navigation", key, receipt_key, os.getuid() + 1, yes)
        path, wrong_path = tmp_path / "worker.sock", tmp_path / "wrong.sock"
        async with worker.listen(path), wrong.listen(wrong_path):
            reader, writer = await asyncio.open_unix_connection(path)
            writer.write((gateway.REQUEST_BYTES + 1).to_bytes(4, "big"))
            await writer.drain()
            assert (await gateway.read_frame(reader, gateway.RESPONSE_BYTES))["value"]["reason"] == "invalid_ipc"
            writer.close()
            request = operation()
            rejected = await gateway.Client(wrong_path, wrong_path, os.getuid(), os.getuid()).call(
                request, gateway.issue(key, wrong.generation, request))
            assert rejected["status"] == "unavailable"
            assert not started.is_set()
            client = gateway.Client(path, path, os.getuid(), os.getuid())
            token = gateway.issue(key, worker.generation, request)
            pending = asyncio.create_task(client.call(request, token))
            await asyncio.wait_for(started.wait(), 2)
            pending.cancel()
            with pytest.raises(asyncio.CancelledError):
                await pending
            await asyncio.wait_for(cancelled.wait(), 2)
            assert (await client.call(request, token))["reason"] == "consent"

    asyncio.run(trial())


def test_expansion_cannot_claim_terminal_without_evidence():
    class IncompleteWorker:
        async def call(self, *args, **kwargs):
            return {"status": "completed", "terminal": FINAL}

    grant = gateway.Consent(session=SESSION, mandates={})
    analysis = gateway.Analysis(IncompleteWorker(), INITIAL, grant)
    report = asyncio.run(analysis.expand([]))
    assert report.status == "unavailable" and report.terminal is None


def test_independent_authority_requires_explicit_review():
    key = secrets.token_bytes(32)
    worker = gateway.Worker("navigation", key, secrets.token_bytes(32), os.getuid(), yes)
    candidate = operation()
    config = {"navigation": {"key": key.hex(), "generation": worker.generation}}
    with pytest.raises(PermissionError):
        gateway_authority.authorize([candidate], config, lambda _operations: False)
    seen = []

    def confirm(operations):
        seen.extend(operations)
        return True

    bundle = gateway_authority.authorize([candidate], config, confirm)
    assert seen == [candidate]
    assert worker.redeem(candidate, bundle.mandates["expand_url"])
