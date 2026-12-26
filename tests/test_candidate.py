"""Boundary checks for the provisioned candidate, without external connections."""

import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace

import httpx
import pytest

from app import gateway_runtime, gateway_web, main, network
from app.security import Settings


def test_gateway_online_requires_explicit_opt_in_and_both_proofs(monkeypatch):
    valid = {"navigation": True, "history": True}
    monkeypatch.setattr(gateway_runtime.gateway_network, "ready", valid.get)
    settings = Settings.from_env({"LINKGUARD_OFFLINE": "false"})
    monkeypatch.delenv("LINKGUARD_GATEWAY_ONLINE", raising=False)
    assert not gateway_runtime.gateway_ready(settings)
    monkeypatch.setenv("LINKGUARD_GATEWAY_ONLINE", "true")
    assert gateway_runtime.gateway_ready(settings)
    assert not gateway_runtime.gateway_ready(Settings.from_env({}))
    for role in valid:
        valid[role] = False
        assert not gateway_runtime.gateway_ready(settings)
        valid[role] = True
    assert not asyncio.run(main.release_egress_check())


def test_duplicate_consent_fields_rejected_before_dispatch():
    async def trial():
        token = "a" * 43
        origin = "https://consent.example.org"
        settings = Settings.from_env({
            "LINKGUARD_MODE": "shared", "LINKGUARD_BIND": "127.0.0.1",
            "LINKGUARD_SHARED_ORIGIN": origin, "LINKGUARD_TRUSTED_PROXY": "127.0.0.1",
            "LINKGUARD_ANALYSIS_TOKEN": token, "LINKGUARD_OFFLINE": "false",
        })
        async def ready():
            pytest.fail("Ambiguous request reached readiness")
        app = gateway_web.create_authority(settings, backend_socket="unused", backend_host="localhost",
                                           key_config=None, ready=ready)
        for service, site in [(main.create_app(Settings.from_env({})), "http://localhost:8787"), (app, origin)]:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=service), base_url=site) as client:
                response = await client.post("/api/analyze", headers={
                    "Origin": site, "Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                    content=b'{"url":"https://example.org/","inspect_active":false,"inspect_active":true}')
                assert response.status_code == 422
                assert response.json()["code"] == "invalid_input"
    asyncio.run(trial())


def test_invalid_redirect_preserves_observed_hop(monkeypatch):
    @asynccontextmanager
    async def fixture(*args, **kwargs):
        yield SimpleNamespace(status_code=302, headers=httpx.Headers({"location": "https://[invalid/"}))
    monkeypatch.setattr(network, "public_response", fixture)
    result = asyncio.run(network.inspect_redirects("https://example.org/"))
    assert (result.status, result.reason, result.terminal) == ("partial", "invalid_redirect", None)
    assert len(result.hops) == 1 and result.hops[0].location is None


def test_gateway_generation_record_is_bounded(tmp_path):
    from app import gateway_network as policy
    directory = tmp_path / "navigation"
    directory.mkdir()
    path = directory / "generation"
    path.write_text("b" * 32, encoding="ascii")
    assert policy.read_generation(directory) == "b" * 32
    path.write_text("b" * 33, encoding="ascii")
    with pytest.raises(ValueError):
        policy.read_generation(directory)
    path.unlink()
    path.symlink_to(tmp_path / "nonexistent")
    with pytest.raises(OSError):
        policy.read_generation(directory)
