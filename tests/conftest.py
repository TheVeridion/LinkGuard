"""Present the unchanged stage-1 tests as valid local ASGI clients."""

import pytest


@pytest.fixture(autouse=True)
def stage_one_local_transport(request, monkeypatch):
    if request.node.path.name != "test_stage1.py":
        return

    from app import main
    from app.security import Settings

    production_app = main.create_app(Settings.from_env({"LINKGUARD_OFFLINE": "false"}))

    async def local_transport(scope, receive, send):
        # Stage 1 used http://test and a bare disconnect scope. Supply real
        # local-mode ASGI metadata before handing off to the normal security gate.
        if scope["type"] == "http":
            headers = list(scope["headers"])
            names = {name for name, _ in headers}
            if b"host" not in names:
                headers.append((b"host", b"localhost:8787"))
            else:
                headers = [
                    (name, b"localhost:8787") if name == b"host" and value == b"test" else (name, value)
                    for name, value in headers
                ]
            scope = {**scope, "headers": headers, "client": scope.get("client") or ("127.0.0.1", 12345)}
        await production_app(scope, receive, send)

    monkeypatch.setattr(main, "app", local_transport)
