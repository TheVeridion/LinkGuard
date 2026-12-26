import asyncio
import logging
import re
import os
import socket
import subprocess
import sys
import time
from contextlib import asynccontextmanager

import httpx
import pytest

from app import main


ANALYSIS_TOKEN = "a" * 43
EXTERNAL_TOKEN = "x" * 43
PUBLIC_ORIGIN = "https://linkguard.example.test"
PROXY_PEER = ("192.0.2.8", 12345)
LOCAL_PEER = ("127.0.0.1", 12345)
PASSIVE = {"url": "https://site.example.org/"}


def run(coro):
    return asyncio.run(coro)


async def call(app, path="/api/analyze", *, base="http://127.0.0.1:8787", peer=LOCAL_PEER,
               method="POST", headers=None, payload=PASSIVE, **kwargs):
    transport = httpx.ASGITransport(app=app, client=peer)
    async with httpx.AsyncClient(transport=transport, base_url=base) as client:
        if method == "POST" and "content" not in kwargs:
            kwargs["json"] = payload
        return await client.request(method, path, headers=headers, **kwargs)


def local_app(quota=None):
    from app.security import Settings

    return main.create_app(Settings.from_env({"LINKGUARD_OFFLINE": "false"}), quota=quota)


def shared_env(**overrides):
    return {
        "LINKGUARD_MODE": "shared",
        "LINKGUARD_OFFLINE": "false",
        "LINKGUARD_BIND": "127.0.0.1",
        "LINKGUARD_SHARED_ORIGIN": PUBLIC_ORIGIN,
        "LINKGUARD_TRUSTED_PROXY": PROXY_PEER[0],
        "LINKGUARD_ANALYSIS_TOKEN": ANALYSIS_TOKEN,
        "LINKGUARD_EXTERNAL_TOKEN": EXTERNAL_TOKEN,
        **overrides,
    }


def shared_app(**overrides):
    from app.security import Settings

    return main.create_app(Settings.from_env(shared_env(**overrides)))


def shared_request(app, *, token=None, peer=PROXY_PEER, headers=None, **kwargs):
    metadata = {"x-forwarded-proto": "https", **(headers or {})}
    if token is not None:
        metadata["authorization"] = f"Bearer {token}"
    return call(app, base=PUBLIC_ORIGIN, peer=peer, headers=metadata, **kwargs)


@pytest.mark.parametrize("headers", [
    {"host": "outside.example.test:8787"},
    [("host", "127.0.0.1:8787"), ("host", "127.0.0.1:8787")],
    {"host": "localhost."},
    {"host": "127.0.0.1:80"},
])
def test_local_rejects_unapproved_or_ambiguous_host_before_analysis(headers):
    response = run(call(main.app, headers=headers))
    assert response.status_code == 400
    assert response.json()["code"] == "invalid_host"


@pytest.mark.parametrize("headers", [
    {"origin": "https://outside.example.test"},
    {"origin": "null"},
    {"origin": "http://localhost:8787"},
    {"sec-fetch-site": "cross-site"},
    {"sec-fetch-site": "same-site"},
])
def test_local_rejects_foreign_origins_and_sites(headers):
    response = run(call(main.app, headers=headers))
    assert response.status_code == 403
    assert response.json()["code"] == "invalid_origin"


def test_local_checks_the_direct_peer_and_ignores_claimed_forwarded_address():
    response = run(call(main.app, peer=("192.0.2.8", 12345), headers={"x-forwarded-for": "127.0.0.1"}))
    assert response.status_code == 403
    assert response.json()["code"] == "untrusted_peer"


def test_local_accepts_same_origin_browser_ipv6_and_originless_cli():
    app = local_app()

    async def verify():
        cli = await call(app)
        browser = await call(
            app, base="http://[::1]:8787", peer=("::1", 12345),
            headers={"origin": "http://[::1]:8787", "sec-fetch-site": "same-origin"},
        )
        assert cli.is_success and browser.is_success

    run(verify())


@pytest.mark.parametrize("headers", [
    {"content-type": "text/plain"},
    [("content-type", "application/json"), ("content-type", "application/json")],
    {},
])
def test_content_type_must_be_single_and_json(headers):
    response = run(call(main.app, headers=headers, content=b'{"url":"https://site.example.org/"}'))
    assert response.status_code == 415
    assert response.json()["code"] == "unsupported_media_type"


@pytest.mark.parametrize("overrides", [
    {"LINKGUARD_MODE": "automatic"},
    {"LINKGUARD_ANALYSIS_TOKEN": ""},
    {"LINKGUARD_BIND": ""},
    {"LINKGUARD_SHARED_ORIGIN": "http://linkguard.example.test"},
    {"LINKGUARD_SHARED_ORIGIN": "https://linkguard.example.test/path"},
    {"LINKGUARD_TRUSTED_PROXY": "0.0.0.0"},
    {"LINKGUARD_TRUSTED_PROXY": "192.0.2.0/24"},
    {"LINKGUARD_EXTERNAL_TOKEN": ANALYSIS_TOKEN},
])
def test_shared_configuration_fails_closed(overrides):
    from app.security import ConfigError, Settings

    with pytest.raises(ConfigError) as exc:
        Settings.from_env(shared_env(**overrides))
    assert ANALYSIS_TOKEN not in str(exc.value)


def test_shared_requires_exact_proxy_peer_tls_marker_and_bearer(monkeypatch):
    app = shared_app()

    async def verify():
        missing = await shared_request(app)
        assert missing.status_code == 401
        assert missing.headers["www-authenticate"].startswith("Bearer")
        assert (await shared_request(app, token="z" * 43)).status_code == 401
        assert (await shared_request(app, token=ANALYSIS_TOKEN, headers={"x-forwarded-proto": "http"})).status_code == 403
        assert (await shared_request(app, token=ANALYSIS_TOKEN, peer=LOCAL_PEER,
                                     headers={"x-forwarded-for": PROXY_PEER[0]})).status_code == 403
        assert (await shared_request(app, token=ANALYSIS_TOKEN,
                                     headers={"origin": "https://other.example.test"})).status_code == 403
        assert (await shared_request(app, token=ANALYSIS_TOKEN,
                                     headers={"origin": PUBLIC_ORIGIN})).status_code == 200

    run(verify())


def test_shared_rejects_external_operations_for_analysis_token_and_respects_opt_in(monkeypatch):
    app = shared_app()
    observed = []

    async def provider(name, _url, result):
        if result["lookup"]["status"] == "pending":
            observed.append(name)
            result["lookup"] = {"status": "no_data"}

    monkeypatch.setattr(main, "analyze_provider", provider)
    monkeypatch.setenv("VT_API_KEY", "synthetic")
    monkeypatch.setenv("URLSCAN_API_KEY", "synthetic")

    async def verify():
        payload = {**PASSIVE, "lookup_virustotal": True}
        denied = await shared_request(app, token=ANALYSIS_TOKEN, payload=payload)
        assert denied.status_code == 403
        assert denied.json()["code"] == "operation_forbidden"
        assert observed == []
        allowed = await shared_request(app, token=EXTERNAL_TOKEN, payload=payload)
        assert allowed.status_code == 200
        assert observed == ["virustotal"]

    run(verify())


def test_rate_and_provider_quota_return_retry_after_without_work(monkeypatch):
    from app.security import Quota

    now = [0.0]
    quota = Quota({
        "api": ((3, 60),),
        "vt_lookup": ((1, 300),),
        "urlscan_lookup": ((2, 300),),
    }, clock=lambda: now[0])
    app = local_app(quota)
    seen = []

    async def provider(name, _url, result):
        if result["lookup"]["status"] == "pending":
            seen.append(name)
            result["lookup"] = {"status": "no_data"}

    monkeypatch.setattr(main, "analyze_provider", provider)

    async def verify():
        assert (await call(app, payload={**PASSIVE, "lookup_virustotal": True})).status_code == 200
        both = {**PASSIVE, "lookup_virustotal": True, "lookup_urlscan": True}
        exhausted = await call(app, payload=both)
        assert exhausted.status_code == 429
        assert exhausted.headers["retry-after"] == "300"
        assert exhausted.json()["code"] == "rate_limited"
        assert seen == ["virustotal"]
        assert (await call(app, payload={**PASSIVE, "lookup_urlscan": True})).status_code == 200
        assert seen == ["virustotal", "urlscan"]
        assert (await call(app)).headers["retry-after"] == "60"
        now[0] += 301
        assert (await call(app, payload=both)).status_code == 200

    monkeypatch.setenv("VT_API_KEY", "synthetic")
    monkeypatch.setenv("URLSCAN_API_KEY", "synthetic")
    run(verify())


def test_policy_headers_cover_html_json_and_rejected_requests():
    async def verify():
        app = main.app
        page = await call(app, "/", method="GET")
        another = await call(app, "/", method="GET")
        blocked = await call(app, headers={"origin": "https://outside.example.test"})
        result = await call(app)
        nonce = re.search(r"script-src 'nonce-([A-Za-z0-9_-]+)'", page.headers.get("content-security-policy", ""))
        assert nonce
        assert f'<script nonce="{nonce[1]}">' in page.text
        assert f'<style nonce="{nonce[1]}">' in page.text
        assert f"style-src 'nonce-{nonce[1]}'" in page.headers["content-security-policy"]
        assert page.headers["content-security-policy"] != another.headers["content-security-policy"]
        for response in (page, blocked, result):
            csp = response.headers["content-security-policy"]
            assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
            assert "'unsafe-inline'" not in csp and "'unsafe-eval'" not in csp
            assert response.headers["x-frame-options"] == "DENY"
            assert response.headers["x-content-type-options"] == "nosniff"
            assert response.headers["referrer-policy"] == "no-referrer"
            assert response.headers["cache-control"] == "no-store"
        assert "script-src 'none'" in result.headers["content-security-policy"]

    run(verify())


def test_validation_errors_are_stable_and_do_not_echo_inputs():
    marker = "SINTETICO-CONFIDENCIAL"
    app = main.app

    async def verify():
        bad = await call(app, payload={"url": marker, "inspect_active": marker})
        unknown = await call(app, f"/unknown?token={marker}", method="GET")
        wrong_method = await call(app, "/api/analyze", method="GET")
        assert (bad.status_code, unknown.status_code, wrong_method.status_code) == (422, 404, 405)
        assert [r.json()["code"] for r in (bad, unknown, wrong_method)] == [
            "invalid_input", "not_found", "method_not_allowed",
        ]
        assert all(marker not in resp.text for resp in (bad, unknown, wrong_method))
        assert wrong_method.headers["allow"] == "POST"

    run(verify())


def test_unexpected_errors_return_generic_json_and_log_only_a_safe_event(monkeypatch, caplog):
    marker = "SINTETICO-DEBUG-CREDENCIAL"

    async def fail(*_):
        raise RuntimeError(marker)

    monkeypatch.setattr(main, "inspect_link", fail)
    with caplog.at_level(logging.WARNING, logger="linkguard"):
        result = run(call(main.app, payload={"url": f"https://site.example.org/{marker}"}))
    assert result.status_code == 500
    assert result.json()["code"] == "internal_error"
    assert marker not in result.text and marker not in caplog.text
    assert any("internal_error" in event.getMessage() and not event.exc_info for event in caplog.records)


def test_sensitive_paths_and_location_values_are_removed_from_results(monkeypatch):
    from app.network import Hop

    marker = "SINTETICO-SEGREDO-DE-CAMINHO"

    async def head(_, **kwargs):
        final = f"https://final.example.org/{marker}"
        return final, [Hop(f"https://site.example.org/{marker}", 302, final), Hop(final, 200, None)]

    monkeypatch.setattr(main, "resolve_redirects", head)
    response = run(call(local_app(), payload={"url": f"https://site.example.org/{marker}", "inspect_active": True}))
    assert response.status_code == 200
    result = response.json()
    assert marker not in response.text
    assert result["original_url"] == "https://site.example.org/"
    assert result["final_url"] == "https://final.example.org/"
    assert result["redirects"][0]["location"] == "https://final.example.org/"


def test_auth_failures_are_throttled_without_blocking_a_valid_bearer():
    from app.security import Quota, Settings

    quota = Quota({"auth": ((2, 60),), "api": ((3, 60),)}, clock=lambda: 10)
    app = main.create_app(Settings.from_env(shared_env()), quota=quota)

    async def verify():
        assert (await shared_request(app)).status_code == 401
        assert (await shared_request(app, token="z" * 43)).status_code == 401
        limit = await shared_request(app)
        assert limit.status_code == 429 and limit.headers["retry-after"] == "60"
        assert (await shared_request(app, token=ANALYSIS_TOKEN)).status_code == 200

    run(verify())


def test_shared_without_external_token_rejects_provider_use_and_public_ui_has_no_secret():
    app = shared_app(LINKGUARD_EXTERNAL_TOKEN="")

    async def verify():
        page = await shared_request(app, path="/", method="GET")
        assert page.is_success and 'id="access-label" hidden' not in page.text
        assert ANALYSIS_TOKEN not in page.text and EXTERNAL_TOKEN not in page.text
        assert (await shared_request(app, token=ANALYSIS_TOKEN)).is_success
        denied = await shared_request(app, token=ANALYSIS_TOKEN, payload={**PASSIVE, "submit_urlscan": True})
        assert denied.status_code == 403
        assert (await shared_request(app, token=EXTERNAL_TOKEN)).status_code == 401

    run(verify())


def test_shared_rejects_ambiguous_proxy_and_origin_headers():
    app = shared_app()

    async def verify():
        dup_proto = [
            ("x-forwarded-proto", "https"), ("x-forwarded-proto", "https"),
            ("authorization", f"Bearer {ANALYSIS_TOKEN}"),
        ]
        response = await call(app, base=PUBLIC_ORIGIN, peer=PROXY_PEER, headers=dup_proto)
        assert response.status_code == 403
        dup_origin = [
            ("x-forwarded-proto", "https"), ("origin", PUBLIC_ORIGIN),
            ("origin", PUBLIC_ORIGIN), ("authorization", f"Bearer {ANALYSIS_TOKEN}"),
        ]
        response = await call(app, base=PUBLIC_ORIGIN, peer=PROXY_PEER, headers=dup_origin)
        assert response.status_code == 403 and response.json()["code"] == "invalid_origin"
        response = await shared_request(
            app, token=ANALYSIS_TOKEN,
            headers={"host": "outside.example.test", "x-forwarded-host": "linkguard.example.test"},
        )
        assert response.status_code == 400

    run(verify())


def test_local_config_reads_only_explicit_environment_and_rejects_nonlocal_bind(tmp_path, monkeypatch):
    from app.security import ConfigError, Settings

    root = tmp_path / "root"
    root.mkdir()
    child = root / "child"
    child.mkdir()
    (root / ".env").write_text("LINKGUARD_MODE=shared\nLINKGUARD_BIND=0.0.0.0\n")
    (child / ".env").write_text("LINKGUARD_PORT=9999\n")
    monkeypatch.chdir(child)
    for key in (*shared_env(), "LINKGUARD_PORT"):
        monkeypatch.delenv(key, raising=False)
    explicit = Settings.from_env()
    assert (explicit.mode, explicit.bind, explicit.port) == ("local", "127.0.0.1", 8787)
    with pytest.raises(ConfigError):
        Settings.from_env({"LINKGUARD_BIND": "0.0.0.0"})
    with pytest.raises(ConfigError):
        Settings.from_env({"LINKGUARD_SHARED_ORIGIN": PUBLIC_ORIGIN})
    with pytest.raises(ConfigError):
        Settings.from_env({"LINKGUARD_PORT": "65536"})


@pytest.mark.parametrize(("error", "body", "media"), [
    ("duplicate", b'{"results":[],"results":[{}]}', "application/json"),
    ("non_finite", b'{"results":[],"total":NaN}', "application/json"),
    ("invalid_media", b'{"results":[]}', "untyped+json"),
])
def test_provider_json_rejects_ambiguous_or_non_json_responses(monkeypatch, error, body, media):
    from app import providers
    from test_stage1 import Chunks

    monkeypatch.setenv("URLSCAN_API_KEY", "synthetic-placeholder")
    monkeypatch.setattr(providers, "resolve_public", _approved_provider)
    sent = []

    @asynccontextmanager
    async def external(method, url, **kwargs):
        sent.append(method)
        response = httpx.Response(
            200, headers={"content-type": media}, stream=Chunks(body),
            request=httpx.Request(method, url),
        )
        try:
            yield response
        finally:
            await response.aclose()

    monkeypatch.setattr(providers, "public_response", external)
    result = run(call(local_app(), payload={**PASSIVE, "lookup_urlscan": True, "submit_urlscan": True}))
    coverage = result.json()["coverage"]["urlscan"]
    assert coverage["lookup"]["status"] == "unavailable", error
    assert coverage["submission"]["status"] == "blocked"
    assert sent == ["GET"]


async def _approved_provider(*_):
    return []


def test_invalid_provider_key_stops_before_dns_and_is_never_echoed(monkeypatch):
    from app import providers

    async def no_dns(*_):
        pytest.fail("Chave inválida atingiu a rede.")

    monkeypatch.setenv("VT_API_KEY", "SINTETICO VALOR INVALIDO")
    monkeypatch.setattr(providers, "resolve_public", no_dns)
    response = run(call(local_app(), payload={**PASSIVE, "lookup_virustotal": True}))
    assert response.json()["coverage"]["virustotal"]["lookup"]["status"] == "unavailable"
    assert "SINTETICO" not in response.text


def test_active_policy_exception_details_do_not_reach_coverage(monkeypatch, caplog):
    from app.network import PolicyError

    async def fail(*_, **kwargs):
        raise PolicyError("SINTETICO-CAMINHO-INTERNO")

    monkeypatch.setattr(main, "resolve_redirects", fail)
    response = run(call(local_app(), payload={**PASSIVE, "inspect_active": True}))
    assert response.json()["coverage"]["active"]["status"] == "blocked"
    assert "SINTETICO" not in response.text and "SINTETICO" not in caplog.text


def test_invalid_shared_launcher_configuration_exits_without_echo():
    env = {key: value for key, value in os.environ.items() if not key.startswith("LINKGUARD_")}
    env.update(shared_env(LINKGUARD_ANALYSIS_TOKEN="SINTETICO-INVALIDO"))
    process = subprocess.run(
        [sys.executable, "-B", "-m", "app.serve"],
        env=env, capture_output=True, text=True, timeout=5,
    )
    output = process.stdout + process.stderr
    assert process.returncode == 2
    assert "event=invalid_configuration" in output
    assert "SINTETICO-INVALIDO" not in output and "Traceback" not in output


def test_supported_launcher_serves_loopback_and_emits_only_sanitized_request_logs():
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    env = {key: value for key, value in os.environ.items() if not key.startswith("LINKGUARD_")}
    env["LINKGUARD_PORT"] = str(port)
    process = subprocess.Popen(
        [sys.executable, "-B", "-m", "app.serve"],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=0.4) as client:
            deadline = time.monotonic() + 5
            while True:
                try:
                    assert client.get("/health").status_code == 200
                except httpx.ConnectError:
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.02)
                    continue
                break
            response = client.post(
                "/api/analyze?raw=SINTETICO-QUERY",
                json={"url": "https://site.example.org/SINTETICO-CORPO", "inspect_active": "not-a-bool"},
                headers={"authorization": "Bearer SINTETICO-HEADER"},
            )
            assert response.status_code == 422 and response.json()["code"] == "invalid_input"
            assert client.get("/").headers["cache-control"] == "no-store"
    finally:
        process.terminate()
        try:
            output, _ = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            output, _ = process.communicate(timeout=5)
    assert "event=invalid_input" in output
    assert "SINTETICO" not in output and "POST /api/analyze" not in output and "Traceback" not in output
