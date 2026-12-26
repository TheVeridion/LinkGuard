import asyncio
import hashlib
import json
import shutil
import subprocess
import sys
from collections import OrderedDict
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from app import main, rdap
from app.security import Settings


ROOT = Path(__file__).resolve().parents[1]
PACKAGED_DATA = rdap.DATA


def candidate(path, *, age=1, org=None):
    template = json.loads((PACKAGED_DATA / "rdap-dns.json").read_bytes())
    template["publication"] = (datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=age)).isoformat()
    if org:
        for suffixes, endpoints in template["services"]:
            if "org" in suffixes:
                endpoints[:] = org
    path.write_text(json.dumps(template, separators=(",", ":")) + "\n", encoding="utf-8")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def update(source, digest, target, *flags):
    return subprocess.run(
        [sys.executable, str(ROOT / "deploy/update_bootstrap.py"), "--source", str(source),
         "--digest", digest, "--target", str(target), *flags],
        capture_output=True, text=True, timeout=10,
    )


@pytest.fixture
def runtime_data(tmp_path, monkeypatch):
    location = tmp_path / "runtime" / "app" / "data"
    location.mkdir(parents=True)
    shutil.copyfile(PACKAGED_DATA / "public_suffix_list.dat", location / "public_suffix_list.dat")
    monkeypatch.setattr(rdap, "DATA", location)
    monkeypatch.setattr(rdap, "CACHE", OrderedDict())
    monkeypatch.setattr(rdap, "COOLDOWN", OrderedDict())
    rdap.catalog.cache_clear()
    yield location
    rdap.catalog.cache_clear()


def test_install_preserves_approved_bytes_and_runtime_loads_them(tmp_path, runtime_data, monkeypatch):
    source = tmp_path / "approved.json"
    target = tmp_path / "staging" / "rdap-dns.json"
    digest = candidate(source)

    trial = update(source, digest, target, "--dry-run")
    assert trial.returncode == 0 and not target.exists()
    installed = update(source, digest, target)
    assert installed.returncode == 0, installed.stderr
    assert target.read_bytes() == source.read_bytes()
    shutil.copyfile(target, runtime_data / "rdap-dns.json")
    monkeypatch.delenv("LINKGUARD_RDAP_SNAPSHOT_SHA256", raising=False)
    with pytest.raises(ValueError, match="Snapshot RDAP inválido"):
        rdap.catalog()
    monkeypatch.setenv("LINKGUARD_RDAP_SNAPSHOT_SHA256", digest)
    assert rdap.endpoints("example.org", datetime.now(timezone.utc))
    assert not rdap.endpoints("example.org", datetime.now(timezone.utc) + timedelta(days=121))


def test_update_rejects_expiry_and_unauthorized_rollback(tmp_path):
    source, target = tmp_path / "approved.json", tmp_path / "rdap-dns.json"
    expired = candidate(source, age=121)
    assert update(source, expired, target, "--dry-run").returncode != 0
    assert update(source, expired, target).returncode != 0 and not target.exists()

    current = candidate(source, age=1)
    assert update(source, current, target).returncode == 0
    installed = target.read_bytes()
    earlier = candidate(source, age=5)
    assert update(source, earlier, target).returncode != 0
    assert update(source, earlier, target, "--rollback-from-sha256", "0" * 64).returncode != 0
    assert target.read_bytes() == installed
    assert update(source, earlier, target, "--rollback-from-sha256", current).returncode == 0
    assert target.read_bytes() == source.read_bytes()


def test_installer_rejects_a_symlink_target_without_touching_either_file(tmp_path):
    source, target = tmp_path / "approved.json", tmp_path / "rdap-dns.json"
    protected = tmp_path / "protected.json"
    protected.write_bytes(b"untouched")
    target.symlink_to(protected)

    result = update(source, candidate(source), target)

    assert result.returncode != 0
    assert target.is_symlink()
    assert protected.read_bytes() == b"untouched"


def test_failed_install_cleans_temporary_file_and_preserves_previous_bytes(tmp_path, monkeypatch):
    from deploy import update_bootstrap

    target = tmp_path / "rdap-dns.json"
    target.write_bytes(b"previous bytes")

    def fail_replace(source, destination):
        assert source.read_bytes() == b"new bytes"
        assert destination == target
        raise OSError("synthetic failure before rename")

    monkeypatch.setattr(update_bootstrap.os, "replace", fail_replace)
    with pytest.raises(OSError, match="synthetic failure"):
        update_bootstrap.write_snapshot(target, b"new bytes")
    assert target.read_bytes() == b"previous bytes"
    assert list(tmp_path.iterdir()) == [target]


@pytest.mark.parametrize(("redirect_host", "approved"), [
    ("registry-backup.example.net", True),
    ("unlisted.example.net", False),
    ("registry-backup.example.org", False),
    ("192.0.2.50", False),
])
def test_redirect_requires_bootstrap_authorization_for_this_object(
        runtime_data, monkeypatch, redirect_host, approved):
    primary = "https://registry.example.org/rdap/"
    alternate = "https://registry-backup.example.net/rdap/"
    digest = candidate(runtime_data / "rdap-dns.json", org=[primary, alternate])
    monkeypatch.setenv("LINKGUARD_RDAP_SNAPSHOT_SHA256", digest)
    calls = []

    @asynccontextmanager
    async def transport(method, url, *, headers):
        calls.append(str(url))
        if url.host == "registry.example.org":
            yield httpx.Response(302, headers={"location": f"https://{redirect_host}/rdap/domain/example.org"})
        else:
            payload = {
                "objectClassName": "domain", "ldhName": "example.org", "rdapConformance": ["rdap_level_0"],
                "events": [{"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"}],
            }
            yield httpx.Response(200, headers={"content-type": "application/rdap+json"},
                                 stream=httpx.ByteStream(json.dumps(payload).encode()))

    monkeypatch.setattr(rdap, "public_response", transport)
    outcome = asyncio.run(rdap.lookup_rdap("www.example.org"))

    assert calls[0] == primary + "domain/example.org"
    if approved:
        assert outcome["status"] == "completed"
        assert calls == [primary + "domain/example.org", alternate + "domain/example.org"]
    else:
        assert outcome["status"] == "blocked"
        assert len(calls) == 1
        assert not rdap.CACHE


def test_unrelated_registration_is_unavailable_and_never_cached(runtime_data, monkeypatch):
    digest = candidate(runtime_data / "rdap-dns.json")
    monkeypatch.setenv("LINKGUARD_RDAP_SNAPSHOT_SHA256", digest)

    @asynccontextmanager
    async def transport(method, url, *, headers):
        payload = {"objectClassName": "domain", "ldhName": "different.example.org",
                   "rdapConformance": ["rdap_level_0"],
                   "events": [{"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"}]}
        yield httpx.Response(200, headers={"content-type": "application/rdap+json"},
                             stream=httpx.ByteStream(json.dumps(payload).encode()))

    monkeypatch.setattr(rdap, "public_response", transport)
    assert asyncio.run(rdap.lookup_rdap("example.org"))["status"] == "unavailable"
    assert not rdap.CACHE


def test_private_suffix_tenant_is_distinct_from_the_registrant(runtime_data, monkeypatch):
    @asynccontextmanager
    async def transport(method, url, *, headers):
        pytest.fail("Tenant triggered a registration query for the hosting platform")
        yield

    monkeypatch.setattr(rdap, "public_response", transport)
    monkeypatch.setenv("LINKGUARD_RDAP_SNAPSHOT_SHA256", candidate(runtime_data / "rdap-dns.json"))
    result = asyncio.run(rdap.lookup_rdap("project.github.io"))
    assert result["reason"] == "private_suffix"
    assert result["domain"] == "github.io"
    assert result["tenant"] == "project.github.io"


def test_offline_and_health_independent_of_an_invalid_rdap_catalog(runtime_data):
    (runtime_data / "rdap-dns.json").write_bytes(b"invalid")

    async def exercise():
        app = main.create_app(Settings.from_env({}))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://127.0.0.1:8787") as client:
            health = await client.get("/health")
            analysis = await client.post("/api/analyze", json={
                "url": "https://site.example.org/", "lookup_rdap": True,
            })
        assert health.status_code == analysis.status_code == 200
        assert health.json() == {"status": "ok"}
        assert analysis.json()["coverage"]["rdap"]["reason"] == "offline"

    asyncio.run(exercise())
