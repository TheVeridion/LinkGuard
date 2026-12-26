"""Docker process entry points for the closed RC5 gateway candidate."""

import argparse
import asyncio
import os
from pathlib import Path
import signal
import tempfile

import uvicorn

from . import gateway, gateway_authority, gateway_network, gateway_web, main
from .security import Settings
from .serve import BACKEND_SOCKET, bind_backend_socket, configure_logging, unlink_socket_if_same


SOCKETS = Path("/run/linkguard-gateway")
KEYS = Path("/run/linkguard-keys")
IDENTITIES = {"navigation": 21001, "history": 21002, "authority": 21003, "backend": 21004}


def client():
    return gateway.Client(SOCKETS / "navigation/ipc.sock", SOCKETS / "history/ipc.sock",
                          IDENTITIES["navigation"], IDENTITIES["history"])


def worker_keys(role):
    return gateway_authority.read_keys(KEYS / f"{role}.json")


def authority_keys():
    keys = worker_keys("authority")
    return {role: {"key": keys[role], "generation": gateway_network.read_generation(SOCKETS / role)}
            for role in ("navigation", "history")}


def publish_generation(directory, generation):
    with tempfile.NamedTemporaryFile(dir=directory, mode="w", encoding="ascii", delete=False) as file:
        pending = Path(file.name)
        try:
            file.write(generation)
            file.flush()
            pending.chmod(0o640)
            pending.replace(directory / "generation")
        finally:
            pending.unlink(missing_ok=True)


def gateway_enabled(settings):
    return not settings.offline and os.environ.get("LINKGUARD_GATEWAY_ONLINE") == "true"


def gateway_ready(settings):
    return gateway_enabled(settings) and all(gateway_network.ready(name) for name in gateway_network.ROLES)


async def run_worker(role, settings, ready=None):
    keys = worker_keys(role)
    async def namespace_ready():
        return (gateway_enabled(settings) and settings.connection_ip_versions == frozenset({4})
                and gateway_network.ready(role, worker.generation))

    worker = gateway.Worker(role, bytes.fromhex(keys["key"]), bytes.fromhex(keys["receipt"]),
                            IDENTITIES["backend"], namespace_ready if ready is None else ready,
                            connection_ip_versions=settings.connection_ip_versions)
    directory = SOCKETS / role
    stop = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)
    async with worker.listen(directory / "ipc.sock"):
        publish_generation(directory, worker.generation)
        await stop.wait()


def backend_app(settings, ready):
    app = main.create_app(settings, egress_check=ready, laboratory_gateway=client())
    app.state.online_release_hold = not gateway_enabled(settings)

    async def local(scope, receive, send):
        if scope["type"] == "http" and scope.get("client") is None:
            scope = {**scope, "client": ("127.0.0.1", 0)}
        await app(scope, receive, send)

    return local


def run_http(application, path, **tls):
    path = Path(path)
    with bind_backend_socket(path) as listener:
        inode = path.lstat().st_ino
        try:
            config = uvicorn.Config(application, proxy_headers=False, access_log=False, server_header=False,
                                    timeout_graceful_shutdown=5, log_level="warning", **tls)
            uvicorn.Server(config).run(sockets=[listener])
        finally:
            unlink_socket_if_same(path, inode)


def entry(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=IDENTITIES)
    role = parser.parse_args(argv).role
    if os.geteuid() != IDENTITIES[role]:
        parser.error("Unexpected process identity.")
    configure_logging()
    config = os.environ
    if role == "authority" and (KEYS / "access.json").exists():
        config = gateway_authority.read_keys(KEYS / "access.json")
        if not isinstance(config, dict):
            parser.error("Unexpected access configuration.")
    settings = Settings.from_env(config)

    async def ready():
        return gateway_ready(settings)

    if role in ("navigation", "history"):
        asyncio.run(run_worker(role, settings))
    elif role == "backend":
        if settings.mode != "local":
            parser.error("The authority requires a private local backend.")
        run_http(backend_app(settings, ready), BACKEND_SOCKET)
    else:
        port = int(config.get("LINKGUARD_GATEWAY_BACKEND_PORT", "18787"))
        backend_host = "127.0.0.1" + (f":{port}" if port != 80 else "")
        application = gateway_web.create_authority(settings, backend_socket=BACKEND_SOCKET, backend_host=backend_host,
                                                   key_config=authority_keys, ready=ready)
        run_http(application, "/run/linkguard-consent/web.sock", ssl_certfile="/run/linkguard-tls/cert.pem",
                 ssl_keyfile="/run/linkguard-tls/key.pem")


if __name__ == "__main__":
    entry()
