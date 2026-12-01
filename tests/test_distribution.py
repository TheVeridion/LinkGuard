import asyncio

import httpx
import pytest

from app import edge


class Body(httpx.AsyncByteStream):
    def __init__(self, value):
        self.value = value

    async def __aiter__(self):
        yield self.value


def request(mode, *, method="POST", path="/api/analyze", scheme="http", headers=None, body=None):
    async def run():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=edge.create_edge(mode)),
            base_url=f"{scheme}://site.example.test",
        ) as client:
            return await client.request(method, path, headers=headers, content=body)
    return asyncio.run(run())


def require_no_upstream(monkeypatch):
    def unexpected(**options):
        pytest.fail("A rejected request reached the backend.")
    monkeypatch.setattr(edge.httpx, "AsyncHTTPTransport", unexpected)


@pytest.mark.parametrize(("mode", "scheme", "headers"), [
    ("native-tls", "http", {"x-forwarded-proto":"https"}),
    ("trusted-terminator", "http", {}),
    ("trusted-terminator", "http", {"x-forwarded-proto":"http"}),
    ("trusted-terminator", "http", [("x-forwarded-proto","https"),("x-forwarded-proto","https")]),
])
def test_bad_transport_is_rejected_before_upstream(monkeypatch, mode, scheme, headers):
    require_no_upstream(monkeypatch)
    response = request(mode, scheme=scheme, headers=headers)
    assert response.status_code == 403
    assert response.json()["code"] == "invalid_transport"
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(("headers", "status"), [
    ([("host","example.test"),("host","example.test")], 400),
    ([("origin","https://example.test"),("origin","https://example.test")], 400),
    ({"x-lab":"x"*17000}, 431),
    ({"content-length":"999999"}, 413),
])
def test_limits_and_duplicate_headers_are_enforced_before_upstream(monkeypatch, headers, status):
    require_no_upstream(monkeypatch)
    assert request("local", headers=headers).status_code == status


def test_stream_is_stopped_using_the_actual_body_size(monkeypatch):
    require_no_upstream(monkeypatch)
    reads = []

    async def payload():
        for chunk in (b"a"*40000, b"b"*40000, b"unread"):
            reads.append(chunk[:1])
            yield chunk

    response = request("local", body=payload())
    assert response.status_code == 413
    assert reads == [b"a", b"b"]


@pytest.mark.parametrize(("mode", "scheme", "forwarded", "expected"), [
    ("local", "http", "https", None),
    ("native-tls", "https", "http", "https"),
    ("trusted-terminator", "http", "https", "https"),
])
def test_fixed_unix_upstream_preserves_authority_origin_and_removes_untrusted_headers(
    monkeypatch, mode, scheme, forwarded, expected,
):
    seen = []

    def receive(upstream):
        seen.append(upstream)
        return httpx.Response(200, headers={
            "content-type":"application/json", "cache-control":"no-store",
            "x-frame-options":"DENY", "set-cookie":"unexpected=ignored",
        }, stream=Body(b'{"ok":true}'))

    def transport(*, uds, trust_env):
        assert uds == edge.BACKEND_SOCKET and trust_env is False
        return httpx.MockTransport(receive)

    monkeypatch.setattr(edge.httpx, "AsyncHTTPTransport", transport)
    response = request(mode, scheme=scheme, path="/api/analyze?drop=SINTETICO", headers={
        "host":"site.example.test", "origin":"https://site.example.test",
        "x-forwarded-for":"192.0.2.5", "x-forwarded-host":"outside.example.test",
        "x-forwarded-proto":forwarded, "cookie":"synthetic=value",
        "authorization":"Bearer synthetic", "content-type":"application/json",
    }, body=b'{"url":"site.example.test"}')
    assert response.status_code == 200 and response.json() == {"ok":True}
    assert response.headers["x-frame-options"] == "DENY"
    assert "set-cookie" not in response.headers
    assert len(seen) == 1
    upstream = seen[0]
    assert upstream.url.path == "/api/analyze" and not upstream.url.query
    assert upstream.headers["host"] == "site.example.test"
    assert upstream.headers["origin"] == "https://site.example.test"
    assert upstream.headers["authorization"] == "Bearer synthetic"
    assert upstream.headers.get("x-forwarded-proto") == expected
    assert all(header not in upstream.headers for header in ("x-forwarded-for","x-forwarded-host","cookie"))


def test_upstream_failure_uses_fixed_error_and_security_headers(monkeypatch):
    def fail(*options, **settings):
        raise httpx.ConnectError("synthetic private socket path")
    monkeypatch.setattr(edge.httpx, "AsyncHTTPTransport", fail)
    response = request("local")
    assert response.status_code == 502
    assert response.json()["code"] == "upstream_unavailable"
    assert "private socket path" not in response.text
    assert response.headers["x-content-type-options"] == "nosniff"


def test_unknown_path_and_method_never_reach_the_unix_socket(monkeypatch):
    require_no_upstream(monkeypatch)
    response = request("local", path="/not-present", method="GET")
    assert response.status_code == 404
    response = request("local", path="/health", method="POST")
    assert response.status_code == 405
    assert response.headers["allow"] == "GET"
