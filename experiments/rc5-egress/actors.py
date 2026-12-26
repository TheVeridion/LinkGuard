"""Disposable fixtures. No DNS, URL parsing, proxying, credentials or product code."""

import argparse
import json
import os
import selectors
import socket
import struct
from pathlib import Path


EDGE_UID, BACKEND_UID, GATEWAY_UID, FIXTURE_UID = 21000, 21001, 21002, 21003
FIXTURES = {
    "v4": ("198.51.100.2", 8080),
    "v6": ("2001:db8:20::2", 8080),
    "host": ("198.51.100.3", 8080),
    "lan": ("198.51.100.4", 8080),
    "tailnet": ("198.51.100.5", 8080),
    "admin": ("198.51.100.2", 8081),
    "metadata": ("198.51.100.6", 8080),
    "protected-v6": ("2001:db8:20::3", 8080),
}
PAYLOAD = b"fixture\n" * 1536
TIMEOUT = 3.0


def request_address(name: str, timeout: float = TIMEOUT) -> dict:
    address, port = FIXTURES[name]
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as stream:
        stream.settimeout(timeout)
        if family == socket.AF_INET:
            # Linux IP_MTU_DISCOVER=10, IP_PMTUDISC_DO=2. Ask the kernel to use PMTUD.
            stream.setsockopt(socket.IPPROTO_IP, 10, 2)
        stream.connect((address, port))
        stream.sendall(PAYLOAD)
        if stream.recv(8) != b"ok":
            raise OSError("fixture incomplete")
        # Linux IP_MTU=14 and IPV6_MTU=24. Read the established route's MTU.
        mtu = stream.getsockopt(socket.IPPROTO_IP, 14) if family == socket.AF_INET else stream.getsockopt(socket.IPPROTO_IPV6, 24)
        return {"result": "ok", "path_mtu": mtu}


def serve_fixtures() -> None:
    with selectors.DefaultSelector() as listeners:
        try:
            for address, port in FIXTURES.values():
                family = socket.AF_INET6 if ":" in address else socket.AF_INET
                server = socket.socket(family, socket.SOCK_STREAM)
                server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                server.bind((address, port))
                server.listen(4)
                listeners.register(server, selectors.EVENT_READ)
            print("ready", flush=True)
            while True:
                for listener, _ in listeners.select():
                    with listener.fileobj.accept()[0] as stream:
                        stream.settimeout(TIMEOUT)
                        try:
                            with stream.makefile("rb") as reader:
                                if reader.read(len(PAYLOAD)) == PAYLOAD:
                                    stream.sendall(b"ok")
                        except OSError:
                            pass
        finally:
            for key in tuple(listeners.get_map().values()):
                key.fileobj.close()


def unix_request(path: Path, operation: str) -> dict:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.settimeout(TIMEOUT + 1)
            stream.connect(str(path))
            stream.sendall(operation.encode("ascii") + b"\n")
            with stream.makefile("rb") as reader:
                return json.loads(reader.readline(256))
    except PermissionError:
        return {"result": "denied"}
    except (OSError, ValueError):
        return {"result": "unavailable"}


def serve_local(path: Path, allowed_uid: int, operation) -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(path))
        path.chmod(0o660)
        server.listen(4)
        print("ready", flush=True)
        while True:
            with server.accept()[0] as stream:
                stream.settimeout(TIMEOUT)
                _, uid, _ = struct.unpack("3i", stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                try:
                    reply = {"result": "denied"}
                    if uid == allowed_uid:
                        with stream.makefile("rb") as reader:
                            command = reader.readline(24)
                        reply = operation(command)
                    stream.sendall(json.dumps(reply).encode("ascii") + b"\n")
                except OSError:
                    pass


def gateway_operation(command: bytes) -> dict:
    if command not in (b"v4\n", b"v6\n"):
        return {"result": "denied"}
    try:
        return request_address(command.strip().decode("ascii"))
    except OSError:
        return {"result": "unavailable"}


def backend_operation(command: bytes, upstream: Path) -> dict:
    if command == b"offline\n":
        return {"result": "offline-ok"}
    if command in (b"v4\n", b"v6\n"):
        return unix_request(upstream, command.strip().decode("ascii"))
    return {"result": "denied"}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="actor", required=True)
    commands.add_parser("fixture")
    commands.add_parser("privileges")
    commands.add_parser("gateway").add_argument("listen", type=Path)
    backend = commands.add_parser("backend")
    backend.add_argument("listen", type=Path)
    backend.add_argument("upstream", type=Path)
    client = commands.add_parser("local")
    client.add_argument("socket", type=Path)
    client.add_argument("operation", choices=("offline", "v4", "v6", "other"))
    direct = commands.add_parser("fixture-check")
    direct.add_argument("name", choices=FIXTURES)
    args = parser.parse_args()
    if args.actor == "fixture":
        serve_fixtures()
    elif args.actor == "gateway":
        serve_local(args.listen, BACKEND_UID, gateway_operation)
    elif args.actor == "backend":
        serve_local(args.listen, EDGE_UID, lambda command: backend_operation(command, args.upstream))
    elif args.actor == "local":
        print(json.dumps(unix_request(args.socket, args.operation)))
    elif args.actor == "fixture-check":
        try:
            print(json.dumps(request_address(args.name, 0.45)))
        except OSError as error:
            print(json.dumps({"result": "denied", "error": type(error).__name__, "errno": error.errno}))
    else:
        fields = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
        wanted = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs")
        print(json.dumps({"uid": os.geteuid(), "gid": os.getegid(), **{key: fields[key].strip() for key in wanted}}))


if __name__ == "__main__":
    main()
