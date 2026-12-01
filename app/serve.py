"""Secure launcher with explicit TCP binding or a protected Unix listener."""

import argparse
import errno
import logging
import os
import socket
import stat
from pathlib import Path

import uvicorn

from .security import ConfigError, Settings


BACKEND_SOCKET = "/run/linkguard/backend.sock"


def configure_logging():
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    for name in ("httpx", "httpcore"):
        logger = logging.getLogger(name)
        logger.handlers.clear()
        logger.setLevel(logging.CRITICAL + 1)
        logger.propagate = False


def unlink_socket_if_same(path: Path, inode: int):
    try:
        record = path.lstat()
        if record.st_ino == inode and stat.S_ISSOCK(record.st_mode) and record.st_uid == os.geteuid():
            path.unlink()
    except FileNotFoundError:
        pass


def bind_backend_socket(path: Path) -> socket.socket:
    directory = path.parent.lstat()
    if (
        not stat.S_ISDIR(directory.st_mode) or path.parent.resolve() != path.parent
        or directory.st_uid != os.geteuid() or directory.st_gid != os.getegid()
        or stat.S_IMODE(directory.st_mode) != 0o770
    ):
        raise OSError("Protected socket directory required.")
    try:
        record = path.lstat()
    except FileNotFoundError:
        record = None
    if record is not None:
        if not stat.S_ISSOCK(record.st_mode) or record.st_uid != os.geteuid():
            raise OSError("Unexpected socket path.")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as existing:
            existing.settimeout(0.25)
            try:
                existing.connect(str(path))
            except OSError as error:
                if error.errno != errno.ECONNREFUSED:
                    raise
            else:
                raise OSError("Socket already serving.")
        unlink_socket_if_same(path, record.st_ino)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    inode = None
    try:
        mask = os.umask(0o117)
        try:
            listener.bind(str(path))
        finally:
            os.umask(mask)
        inode = path.lstat().st_ino
        listener.listen(64)
    except BaseException:
        listener.close()
        if inode is not None:
            unlink_socket_if_same(path, inode)
        raise
    return listener


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--container-socket", action="store_true")
    use_socket = parser.parse_args(argv).container_socket
    configure_logging()
    try:
        settings = Settings.from_env()
        if use_socket and (
            settings.bind != "127.0.0.1"
            or (settings.mode == "shared" and str(settings.trusted_proxy) != "127.0.0.1")
        ):
            raise ConfigError("The isolated socket requires the dedicated local transport.")
    except ConfigError:
        logging.getLogger("linkguard").error("event=invalid_configuration")
        return 2

    from .main import app

    async def unix_application(scope, receive, send):
        if scope["type"] == "http" and scope.get("client") is None:
            scope = {**scope, "client": ("127.0.0.1", 0)}
        await app(scope, receive, send)

    options = {
        "host": settings.bind, "port": settings.port, "workers": 1, "proxy_headers": False,
        "access_log": False, "server_header": False, "log_level": "warning", "timeout_graceful_shutdown": 5,
    }
    if not use_socket:
        uvicorn.run(app, **options)
        return 0

    path = Path(BACKEND_SOCKET)
    try:
        listener = bind_backend_socket(path)
    except OSError:
        logging.getLogger("linkguard").error("event=invalid_backend_socket")
        return 2
    with listener:
        inode = path.lstat().st_ino
        try:
            uvicorn.Server(uvicorn.Config(unix_application, **options)).run(sockets=[listener])
        finally:
            unlink_socket_if_same(path, inode)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
