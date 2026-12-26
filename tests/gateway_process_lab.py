"""Run the synthetic RC5 pipeline in four isolated Linux processes."""

import asyncio
from contextlib import ExitStack
import ctypes
import json
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess
import sys
import tempfile
import time

import httpx
import uvicorn

from app import gateway, gateway_authority, main, providers
from app.security import Settings
from gateway_fixtures import FINAL, INITIAL, SESSION, install_fixtures


ROLES = {"navigation": 21001, "history": 21002, "authority": 21003, "backend": 21004}


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def isolate(role):
    check(os.getuid() == 0 and socket.if_nameindex() == [(1, "lo")], "Expected the isolated root lab")
    libc = ctypes.CDLL(None, use_errno=True)
    check(libc.unshare(0x40000000) == 0, "Could not create private network namespace")  # CLONE_NEWNET
    for cap in range(64):
        libc.prctl(24, cap, 0, 0, 0)  # PR_CAPBSET_DROP; above cap_last_cap returns EINVAL
    check(libc.prctl(38, 1, 0, 0, 0) == 0, "Could not set no_new_privs")
    uid = ROLES[role]
    os.setgroups([])
    os.setgid(uid)
    os.setuid(uid)
    check(libc.prctl(23, 12, 0, 0, 0) == 0 and os.geteuid() == uid, "Unexpected process privileges")
    check(socket.if_nameindex() == [(1, "lo")], "Unexpected interfaces in process")


async def fixture_policy():
    return True


async def run_worker(role, room, config):
    credentials = tuple(providers.provider_key(name) for name in ("virustotal", "urlscan"))
    check(all(credentials) if role == "history" else not any(credentials), "Credential segregation failed")
    install_fixtures(setattr, [], credentials)
    worker = gateway.Worker(role, bytes.fromhex(config["key"]), bytes.fromhex(config["receipt"]), ROLES["backend"],
                            fixture_policy)
    async with worker.listen(room / role / "ipc.sock"):
        print(worker.generation, flush=True)
        await asyncio.Event().wait()


def grant_bundle(config):
    operations = []
    for name in gateway.COSTS:
        expand = name == "expand_url"
        scope = "initial" if expand else "final"
        operations.append(gateway.Operation(operation=name, subject=INITIAL if expand else FINAL, session=SESSION,
                          scope=scope, source_digest="" if expand else gateway.source_digest(INITIAL)))
    # The lab preset authorizes only the fixed, synthetic operations above.
    bundle = gateway_authority.authorize(operations, config, lambda reviewed: tuple(operations) == reviewed)
    print(bundle.model_dump_json(), flush=True)


def run_backend(room):
    check(not providers.provider_available("virustotal") and not providers.provider_available("urlscan"),
          "Backend can read provider secrets")
    client = gateway.Client(room / "navigation/ipc.sock", room / "history/ipc.sock",
                            ROLES["navigation"], ROLES["history"])
    application = main.create_app(Settings.from_env({"LINKGUARD_OFFLINE": "false"}), egress_check=fixture_policy,
                                  laboratory_gateway=client)

    async def local(scope, receive, send):
        if scope["type"] == "http" and scope.get("client") is None:
            scope = {**scope, "client": ("127.0.0.1", 0)}
        await application(scope, receive, send)

    uvicorn.run(local, uds=str(room / "backend/api.sock"), access_log=False, log_level="critical",
                proxy_headers=False, lifespan="off")


def child(role, room):
    isolate(role)
    providers.SECRETS_DIRECTORY = room / "secrets"
    config = json.load(sys.stdin)
    if role in ("navigation", "history"):
        asyncio.run(run_worker(role, room, config))
    elif role == "authority":
        check(not providers.provider_available("virustotal"), "Authority can read provider secrets")
        grant_bundle(config)
    else:
        run_backend(room)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
    if process.stdout:
        process.stdout.close()


def start(stack, role, room, config):
    source = Path(__file__).resolve()
    process = subprocess.Popen([sys.executable, "-B", str(source), role, str(room)], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, text=True, env={"PYTHONPATH": str(source.parents[1])})
    stack.callback(stop, process)
    with process.stdin as channel:
        json.dump(config, channel)
    return process


def line(process):
    ready, _, _ = select.select([process.stdout], [], [], 4)
    check(ready, "Timed out waiting for lab component")
    text = process.stdout.readline().strip()
    check(bool(text), "Lab component exited before readiness")
    return text


def prepare(room):
    room.chmod(0o711)
    for role in ("navigation", "history", "backend", "secrets"):
        path = room / role
        path.mkdir()
        os.chown(path, ROLES["history" if role == "secrets" else role], ROLES["backend"])
        path.chmod(0o2750 if role in ("navigation", "history") else 0o700)
    for name in ("virustotal", "urlscan"):
        path = room / "secrets" / name
        path.write_text(secrets.token_hex(20), encoding="ascii")
        os.chown(path, ROLES["history"], ROLES["history"])
        path.chmod(0o600)


def run():
    check(os.getuid() == 0 and socket.if_nameindex() == [(1, "lo")], "Run inside the documented networkless chroot")
    with tempfile.TemporaryDirectory(prefix="rc5-gateway-") as directory, ExitStack() as stack:
        room = Path(directory)
        prepare(room)
        receipt = secrets.token_hex(32)
        authority = {}
        for role in ("navigation", "history"):
            key = secrets.token_hex(32)
            worker = start(stack, role, room, {"key": key, "receipt": receipt})
            authority[role] = {"key": key, "generation": line(worker)}
        bundle = json.loads(line(start(stack, "authority", room, authority)))
        backend = start(stack, "backend", room, {})
        path = room / "backend/api.sock"
        deadline = time.monotonic() + 4
        while not path.exists() and backend.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(path)), base_url="http://127.0.0.1:8787") as browser:
            body = {"url": INITIAL, "inspect_active": True, "lookup_rdap": True, "rdap_target": "final",
                    "lookup_virustotal": True, "lookup_urlscan": True, "reputation_target": "final"}
            blocked = browser.post("/api/analyze", json=body).json()
            check(blocked["coverage"]["active"]["reason"] == "consent", "Missing consent was accepted")
            response = browser.post("/api/analyze", json={**body, "gateway_consent": bundle})
            result = response.json()
            check(response.status_code == 200 and result["final_url"] == FINAL and len(result["redirects"]) == 2,
                  "Expansion did not complete")
            check(result["coverage"]["rdap"]["status"] == "completed", "RDAP did not complete")
            for name in ("virustotal", "urlscan"):
                check(result["coverage"][name]["lookup"]["consulted_origin"] == FINAL, "Wrong historical origin")
            print(json.dumps({"uids": ROLES, "active": "completed", "redirects": 2, "rdap": "completed",
                              "histories": 2, "missing_consent": "blocked", "external_requests": 0}, sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) == 3:
        child(sys.argv[1], Path(sys.argv[2]))
    else:
        run()
