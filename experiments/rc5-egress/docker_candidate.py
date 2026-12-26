"""Build and run the closed candidate with a disposable Compose project."""

import argparse
import base64
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

from bridge_acceptance import apply_policy, ingress_policy
from build_candidate import ROOT, TAG, build
from docker_runtime import Trial, tool_payload
import live_acceptance


DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
ORIGIN = "https://consent.example.org"
VOLUMES = ("backend-socket", "navigation", "history", "authority-socket", "navigation-keys", "history-keys",
           "authority-keys", "authority-tls")
INIT = """
import json, os, pathlib, sys
p = json.load(sys.stdin)
for volume, config in p.items():
    uid, mode, files = config
    folder = pathlib.Path("/lab") / volume
    os.chown(folder, 0, 0)
    for name, (content, owner, perms) in files.items():
        target = folder / name
        target.write_text(content, encoding="ascii")
        target.chmod(perms)
        os.chown(target, owner, 21004)
    folder.chmod(mode)
    os.chown(folder, uid, 21004)
"""
CHECK = """
import json, os, socket, ssl, sys, time
import httpx
cfg = json.load(sys.stdin)
assert [name for _, name in socket.if_nameindex()] == ["lo"]
cert = ssl.create_default_context(cadata=cfg["certificate"])
transport = httpx.HTTPTransport(uds="/consent/web.sock", verify=cert, trust_env=False)
with httpx.Client(transport=transport, base_url=cfg["origin"], trust_env=False, timeout=2) as browser:
    deadline = time.monotonic() + 8
    while True:
        try:
            landing = browser.get("/")
            break
        except httpx.ConnectError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.15)
    assert landing.status_code == 200
    assert 'id="gateway-consent-label" hidden' in landing.text
    data = {"url": "https://short.example.org/path", "inspect_active": True, "lookup_rdap": True}
    headers = {"Authorization": "Bearer " + cfg["token"]}
    assert browser.post("/api/analyze", headers=headers, json=data).status_code == 403
    headers["Origin"] = cfg["origin"]
    result = browser.post("/api/analyze", headers=headers, json=data)
    assert result.status_code == 200, result.text
    coverage = result.json()["coverage"]
    assert coverage["passive"]["status"] == "completed"
    assert coverage["active"]["reason"] == "online_release_hold"
    assert coverage["rdap"]["reason"] == "online_release_hold"
    print(json.dumps({"tls_verified": True, "origin_required": True, "offline_analysis": "completed",
                      "online_release": "blocked"}))
"""


def invoke(*command, source=None, check=True):
    return subprocess.run(command, text=True, input=source, check=check, capture_output=True, timeout=35)


def preview(clean, parent, project, port, output, packages, cert, token, safe, origin, duration=3600, on_tick=None):
    trial = Trial(clean, tool_payload(parent / "nft", packages))
    ingress = project + "-ingress"
    bridge = project + "-local"
    invoke(*DOCKER, "network", "create", "--driver", "bridge", bridge)
    clean.callback(invoke, *DOCKER, "network", "rm", bridge)
    flags = [flag for flag in safe if not flag.startswith("--network=")]
    invoke(*DOCKER, "run", "-d", *flags, "--name", ingress, "--network", bridge,
           "--publish", f"127.0.0.1:{port}:8443", "--user=21005:21004", "--pids-limit=32",
           "--memory=96m", "--cpus=0.5", "--volume", f"{project}_authority-socket:/run/linkguard-consent:ro",
           TAG, "-B", "-c", "import time; time.sleep(3900)")
    clean.callback(Trial.remove, ingress)
    rules = apply_policy(trial, ingress, ingress_policy())
    if sum(item.get("chain", {}).get("policy") == "drop" for item in rules) != 3:
        raise RuntimeError("Ingress policy failed before startup.")
    invoke(*DOCKER, "exec", "-d", ingress, "python", "-B", "-m", "app.gateway_ingress")
    bound = invoke(*DOCKER, "port", ingress, "8443/tcp").stdout.strip()
    if bound != f"127.0.0.1:{port}":
        raise RuntimeError("Invalid publication.")
    output.mkdir(mode=0o700)
    copied = output / "cert.pem"
    copied.write_bytes(cert.read_bytes())
    credential = output / "access.txt"
    with os.fdopen(os.open(credential, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="ascii") as file:
        file.write(token + "\n")
    pem = invoke("openssl", "x509", "-in", str(cert), "-pubkey", "-noout").stdout
    der = base64.b64decode("".join(pem.splitlines()[1:-1]), validate=True)
    spki = base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")
    (output / "preview.json").write_text(json.dumps({"url": origin, "project": project, "minutes": duration // 60,
                                                     "spki": spki}),
                                         encoding="ascii")
    print(json.dumps({"local_preview": origin, "loopback_only": True, "release": "blocked"}), flush=True)
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline and not (output / "STOP").exists():
        if on_tick is not None and on_tick():
            print(json.dumps({"provider_credentials": "compartmentalized"}), flush=True)
            (output / "history-ready").touch()
            on_tick = None
        time.sleep(0.5)
    credential.unlink(missing_ok=True)


def main():
    global TAG
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--archive", type=Path)
    source.add_argument("--image", help="Use an already built local audit image.")
    parser.add_argument("--preview-dir", type=Path)
    parser.add_argument("--port", type=int)
    parser.add_argument("--nft-packages", type=Path)
    parser.add_argument("--live-stage", choices=live_acceptance.STAGES)
    parser.add_argument("--credentials", type=Path)
    parser.add_argument("--live-preflight", action="store_true")
    args = parser.parse_args()
    if args.preview_dir and (not args.port or not 1024 <= args.port <= 65535 or args.nft_packages is None
                             or args.preview_dir.exists()):
        parser.error("Preview requires a new directory, an available high port and local nftables packages.")
    origin = f"https://127.0.0.1:{args.port}" if args.preview_dir else ORIGIN
    if args.live_preflight and (not args.live_stage or not args.nft_packages or args.preview_dir):
        parser.error("Preflight requires a stage and the local nftables packages.")
    if args.live_stage and args.preview_dir is None and not args.live_preflight:
        parser.error("The online acceptance stage requires a dedicated loopback preview.")
    credential_names = live_acceptance.CREDENTIALS.get(args.live_stage)
    if credential_names and not args.live_preflight:
        if args.credentials is None:
            parser.error("Provide the private credentials directory for the reputation stage.")
        try:
            live_acceptance.read_credentials(args.credentials, credential_names, check_only=True)
        except FileNotFoundError:
            pass
    project = "rc5gw" + secrets.token_hex(6)
    if args.image:
        if args.live_stage:
            parser.error("Use the closed profile when verifying an already built image.")
        TAG = args.image
    elif args.live_stage:
        TAG = f"linkguard-gateway-lab:{project}"
    existing = invoke(*DOCKER, "image", "ls", "--quiet", TAG).stdout.strip()
    if args.image and not existing:
        raise SystemExit("The audit image must already be available locally.")
    if not args.image and existing:
        raise SystemExit(f"Remove only a previously verified disposable {TAG} before this run.")
    with tempfile.TemporaryDirectory(prefix="rc5-gateway-docker-") as room, ExitStack() as clean:
        parent = Path(room)
        if args.archive:
            isolate = parent / "candidate.tar"
            build(args.archive, isolate, TAG)
            invoke(*DOCKER, "load", "--input", str(isolate))
            clean.callback(invoke, *DOCKER, "image", "rm", TAG)
        image = invoke(*DOCKER, "image", "inspect", TAG, "--format", "{{.ID}}").stdout.strip()
        print(json.dumps({"image_id": image}), flush=True)
        token = secrets.token_urlsafe(40)
        settings = parent / "authority.env"
        values = {
            "LINKGUARD_MODE": "shared", "LINKGUARD_BIND": "127.0.0.1", "LINKGUARD_SHARED_ORIGIN": origin,
            "LINKGUARD_TRUSTED_PROXY": "127.0.0.1", "LINKGUARD_ANALYSIS_TOKEN": secrets.token_urlsafe(40),
            "LINKGUARD_EXTERNAL_TOKEN": token, "LINKGUARD_OFFLINE": "false",
        }
        settings.write_text("".join(f"{name}={value}\n" for name, value in values.items()), encoding="ascii")
        settings.chmod(0o600)
        os.environ.update(LINKGUARD_GATEWAY_IMAGE=TAG, LINKGUARD_AUTHORITY_ENV=str(settings))
        compose = (*DOCKER, "compose", "--project-name", project, "-f", str(ROOT / "compose.gateway.yaml"))
        if args.live_stage:
            compose, nets = live_acceptance.prepare_project(compose, args.live_stage, parent / "live-compose.json")
        clean.callback(invoke, *compose, "down", "--volumes")
        invoke(*compose, "create", "--pull", "never", "--no-build")
        cert, key = parent / "cert", parent / "key"
        name, san = ("127.0.0.1", "IP:127.0.0.1") if args.preview_dir else ("consent.example.org", "DNS:consent.example.org")
        invoke("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
               f"/CN={name}", "-addext", f"subjectAltName={san}",
               "-keyout", str(key), "-out", str(cert))
        nav, hist, receipt = (secrets.token_hex(32) for _ in range(3))
        config = {
            "backend-socket": (21004, 0o770, {}), "authority-socket": (21003, 0o770, {}),
            "navigation": (21001, 0o750, {}), "history": (21002, 0o750, {}),
            "navigation-keys": (21001, 0o700, {"navigation.json": (json.dumps({"key": nav, "receipt": receipt}), 21001, 0o600)}),
            "history-keys": (21002, 0o700, {"history.json": (json.dumps({"key": hist, "receipt": receipt}), 21002, 0o600)}),
            "authority-keys": (21003, 0o700, {"authority.json": (json.dumps({"navigation": nav, "history": hist}), 21003, 0o600)}),
            "authority-tls": (21003, 0o700, {"cert.pem": (cert.read_text(), 21003, 0o600),
                                          "key.pem": (key.read_text(), 21003, 0o600)}),
        }
        mounts = [arg for volume in VOLUMES for arg in ("--volume", f"{project}_{volume}:/lab/{volume}")]
        safe = ("--rm", "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
                "--security-opt=no-new-privileges", "--entrypoint=python")
        invoke(*DOCKER, "run", "-i", *safe, "--cap-add=CHOWN", "--user=0:0", *mounts, TAG, "-B", "-c", INIT,
               source=json.dumps(config))
        if args.live_stage:
            holders = live_acceptance.launch(compose, nets, args.live_stage, args.nft_packages,
                                              parent, clean, preflight=args.live_preflight)
            if args.live_preflight:
                print(json.dumps({"preflight": args.live_stage, "http_requests": 0}), flush=True)
                return
        else:
            invoke(*compose, "up", "--detach", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "20")
        if args.preview_dir:
            tick = (lambda: live_acceptance.stage_credentials(holders["history"], args.credentials, credential_names)
                    ) if credential_names else None
            preview(clean, parent, project, args.port, args.preview_dir, args.nft_packages, cert, token, safe, origin,
                    480 if args.live_stage else 3600, on_tick=tick)
            return
        probe = invoke(*DOCKER, "run", "-i", *safe, "--user=21004:21004",
                       "--volume", f"{project}_authority-socket:/consent:ro", TAG, "-B", "-c", CHECK,
                       source=json.dumps({"token": token, "origin": ORIGIN, "certificate": cert.read_text()}))
        print(probe.stdout.strip(), flush=True)
        for role in ("navigation", "history", "backend", "authority"):
            ident = invoke(*compose, "ps", "--quiet", role).stdout.strip()
            value = invoke(*DOCKER, "inspect", "--format", "{{.HostConfig.NetworkMode}} {{.State.Running}}", ident).stdout.strip()
            if value != "none true":
                raise RuntimeError(f"Unexpected network or health for {role}: {value}")
        print(json.dumps({"roles_running": 4, "network_mode": "none", "external_calls": 0}), flush=True)
        generation = ("exec", "-T", "history", "python", "-B", "-c",
                      "from pathlib import Path; print(Path('/run/linkguard-gateway/history/generation').read_text())")
        previous = invoke(*compose, *generation).stdout.strip()
        invoke(*compose, "kill", "-s", "SIGKILL", "history")
        stayed = invoke(*DOCKER, "run", "-i", *safe, "--user=21004:21004",
                        "--volume", f"{project}_authority-socket:/consent:ro", TAG, "-B", "-c", CHECK,
                        source=json.dumps({"token": token, "origin": ORIGIN, "certificate": cert.read_text()}))
        invoke(*compose, "start", "history")
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            observed = invoke(*compose, *generation, check=False)
            if observed.returncode == 0 and observed.stdout.strip() != previous:
                break
            time.sleep(0.15)
        else:
            raise RuntimeError("The history generation did not rotate after restart.")
        print(json.dumps({"worker_recreated": True, "generation_rotated": True,
                          "offline_with_worker_stopped": json.loads(stayed.stdout)["offline_analysis"]}), flush=True)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.stderr) from None
