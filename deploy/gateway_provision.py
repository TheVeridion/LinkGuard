"""Provision one RC5 installation on a local Docker Engine from approved local inputs."""

import argparse
import base64
from contextlib import ExitStack
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app import gateway_network as network

DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
SAFE = ("--pull=never", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--pids-limit=32", "--memory=96m", "--cpus=0.5", "--entrypoint=python")
ADMIN = ("--cap-add=NET_ADMIN", "--tmpfs=/tools:rw,exec,mode=0755,size=24m")
LINKS = {
    "navigation": ("nav0", "192.0.2.1/30", "192.0.2.2/30"),
    "history": ("hist0", "192.0.2.5/30", "192.0.2.6/30"),
}
PACKAGES = {
    "libnftables1_1.0.9-1ubuntu0.2_amd64.deb": "36a9a86d6d6960f83ac4044168ffc0680ac9a1d268b5824131727263a82fd1e4",
    "libnftnl11_1.2.6-2build1_amd64.deb": "e5bde5c9cbb95082700011f0b7ef2c0a41900b0a9fd7434f6e90448e2a7b4e50",
    "nftables_1.0.9-1ubuntu0.2_amd64.deb": "f96a115276765bc0bce5348e5ed1727b250e1d3c9a6f1274bc9edb114969c6b7",
}
TOOLS = """
import base64, json, os, socket, subprocess, sys
from pathlib import Path

def unpack(files):
    for name, content in files.items():
        path = Path('/tools') / name
        path.write_bytes(base64.b64decode(content))
        path.chmod(0o755)

def run(*args, data=None, fds=()):
    return subprocess.run(args, input=data, text=True, capture_output=True, check=True, timeout=8, pass_fds=fds,
                          env={'PATH': '/tools:/usr/bin:/bin', 'LD_LIBRARY_PATH': '/tools'}).stdout
"""
PERIMETER_PROCESS = TOOLS + """
payload = json.loads(sys.stdin.readline())
unpack(payload['tools'])
assert {name for _, name in socket.if_nameindex()} == {'lo', 'eth0'}
run('nft', '-f', '-', data=payload['rules'])
print('closed', flush=True)
try:
    # EOF means the provisioning supervisor disconnected.
    sys.stdin.read()
finally:
    run('nft', '-f', '-', data='flush set inet linkguard_perimeter active')
"""
INIT = """
import json, os, sys
from pathlib import Path
for volume, (uid, mode, files) in json.load(sys.stdin).items():
    folder = Path('/volumes') / volume
    os.chown(folder, 0, 0)
    for name, content in files.items():
        target = folder / name
        with target.open('x', encoding='ascii') as stream:
            stream.write(content)
        target.chmod(0o600)
        os.chown(target, uid, 21004)
    folder.chmod(mode)
    os.chown(folder, uid, 21004)
"""


def command(*args, source=None, check=True):
    return subprocess.run((*DOCKER, *args), input=source, text=True, capture_output=True, timeout=50, check=check)


def tool_payload(directory, archives):
    for name, expected in PACKAGES.items():
        with (archives / name).open("rb") as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != expected:
                raise ValueError(f"Wrong SHA-256 for {name}")
        subprocess.run(["dpkg-deb", "-x", str(archives / name), str(directory)], check=True, timeout=10)
    multiarch = "x86_64-linux-gnu"
    paths = [directory / "usr/sbin/nft", Path("/usr/sbin/ip")]
    paths.extend((directory / "usr/lib" / multiarch).glob("*.so.*"))
    for name in ("bpf", "elf", "mnl", "cap", "z", "zstd", "xtables", "edit", "gmp", "jansson", "tinfo", "bsd", "md"):
        paths.extend(Path("/usr/lib", multiarch).glob(f"lib{name}.so.*"))
    return {path.name: base64.b64encode(path.read_bytes()).decode("ascii") for path in paths}


def private_file(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "r", encoding="ascii") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 65536:
            raise ValueError("Expected a private regular configuration file.")
        return stream.read(65537)


class Installation:
    def __init__(self, cleanup, room, image, packages, resolver, protected=()):
        self.cleanup, self.room = cleanup, room
        self.image = command("image", "inspect", "--format", "{{.Id}}", image).stdout.strip()
        self.tools = tool_payload(room / "packages", packages)
        self.resolver = str(network.resolver_ip(resolver))
        self.protected = tuple(str(ipaddress.IPv4Network(item)) for item in protected)
        self.project = "linkguard-gw-" + secrets.token_hex(8)
        self.router = self.project + "-perimeter"
        self.roles = {}

    def helper(self, namespace, program, *, peer=None):
        sharing = (f"--pid=container:{peer}",) if peer else ()
        result = command("run", "--rm", "-i", *SAFE, *ADMIN, "--user=0:0",
                         f"--network=container:{namespace}", *sharing, self.image, "-IB", "-",
                         source=TOOLS + f"\nunpack({self.tools!r})\n" + program)
        return result.stdout.strip()

    def compose(self, *args):
        return command("compose", "--project-name", self.project, "--env-file", str(self.room / "compose.env"),
                       "-f", str(ROOT / "compose.gateway.yaml"), "-f", str(self.room / "dns.json"), *args)

    def workloads(self, config, *, online=False):
        for name in ("cert.pem", "key.pem"):
            content = private_file(config / name)
            fd = os.open(self.room / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as stream:
                stream.write(content)
        # Never send bearer tokens to Compose or Docker's inspectable environment.
        auth_path = self.room / "authority.env"
        authority = {}
        for line in private_file(config / "authority.env").splitlines():
            name, _, value = line.partition("=")
            if name.strip() in ("LINKGUARD_ANALYSIS_TOKEN", "LINKGUARD_EXTERNAL_TOKEN"):
                authority[name.strip()] = value.strip()
            elif line.strip() and not line.lstrip().startswith("#"):
                if name not in {"LINKGUARD_MODE", "LINKGUARD_BIND", "LINKGUARD_PORT", "LINKGUARD_SHARED_ORIGIN",
                                "LINKGUARD_TRUSTED_PROXY", "LINKGUARD_OFFLINE", "LINKGUARD_GATEWAY_BACKEND_PORT"}:
                    raise ValueError("Unexpected authority configuration field.")
                authority[name] = value.strip()
        auth_path.touch(mode=0o600)
        resolv = self.room / "resolv.conf"
        resolv.write_text(f"nameserver {self.resolver}\noptions timeout:1 attempts:2\n", encoding="ascii")
        resolv.chmod(0o644)
        overrides = {"services": {
            role: {"volumes": [f"{resolv}:/etc/resolv.conf:ro"]} for role in LINKS
        }}
        credentials = {}
        for provider in ("virustotal", "urlscan"):
            try:
                value = private_file(config / provider).strip()
            except FileNotFoundError:
                continue
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,256}", value, re.ASCII):
                raise ValueError(f"Invalid credential format for {provider}.")
            credentials[provider] = value
        for role in (*LINKS, "authority", "backend"):
            environment = {"LINKGUARD_GATEWAY_ONLINE": "true" if online else "false"}
            if role in LINKS:
                environment["LINKGUARD_OFFLINE"] = "false" if online else "true"
            overrides["services"].setdefault(role, {})["environment"] = environment
        overrides["volumes"] = {"history-credentials": {}}
        overrides["services"]["history"]["volumes"].append("history-credentials:/run/linkguard-secrets:ro")
        (self.room / "dns.json").write_text(json.dumps(overrides), encoding="ascii")
        (self.room / "compose.env").write_text(
            f"LINKGUARD_GATEWAY_IMAGE={self.image}\nLINKGUARD_AUTHORITY_ENV={self.room / 'authority.env'}\n",
            encoding="ascii")
        self.cleanup.callback(self.compose, "down", "--volumes", "--timeout", "4")
        self.compose("create", "--no-build", "--pull", "never")
        nav, hist, receipt = (secrets.token_hex(32) for _ in range(3))
        keys = {"navigation": nav, "history": hist}
        volumes = {
            "backend-socket": (21004, 0o770, {}), "authority-socket": (21003, 0o770, {}),
            "authority-keys": (21003, 0o700, {"authority.json": json.dumps(keys), "access.json": json.dumps(authority)}),
            "authority-tls": (21003, 0o700, {name: (self.room / name).read_text(encoding="ascii")
                                            for name in ("cert.pem", "key.pem")}),
            "history-credentials": (21002, 0o700, credentials),
        }
        for uid, (role, key) in enumerate(keys.items(), 21001):
            volumes[role] = (uid, 0o750, {})
            volumes[f"{role}-keys"] = (uid, 0o700, {f"{role}.json": json.dumps({"key": key, "receipt": receipt})})
        mounts = [arg for name in volumes for arg in ("--mount", self.mount(name, f"/volumes/{name}"))]
        command("run", "--rm", "-i", *SAFE, "--network=none", "--user=0:0", "--cap-add=CHOWN",
                *mounts, self.image, "-IB", "-c", INIT, source=json.dumps(volumes))
        self.compose("up", "--detach", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "20")
        self.roles = {role: self.compose("ps", "-q", role).stdout.strip() for role in (*LINKS, "backend", "authority")}

    def mount(self, volume, destination):
        return f"type=volume,source={self.project}_{volume},target={destination}"

    def start_perimeter(self, bridge):
        # The supervised perimeter has no backend HTTP socket.
        self.process = subprocess.Popen((*DOCKER, "run", "--rm", "-i", *SAFE, *ADMIN, "--no-healthcheck",
                                         "--name", self.router,
                                         "--network", bridge, "--sysctl=net.ipv4.ip_forward=1", "--user=0:0",
                                         self.image, "-IB", "-c", PERIMETER_PROCESS),
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.cleanup.callback(self.stop_perimeter)
        workers = {device: ip.split("/")[0] for device, _, ip in LINKS.values()}
        payload = {"tools": self.tools, "rules": network.perimeter_policy(self.resolver, workers, self.protected)}
        self.process.stdin.write(json.dumps(payload) + "\n")
        self.process.stdin.flush()
        readable, _, _ = select.select([self.process.stdout], [], [], 8)
        if not readable or self.process.stdout.readline().strip() != "closed":
            raise RuntimeError("The perimeter did not start closed.")

    def stop_perimeter(self):
        try:
            self.process.stdin.close()
        except BrokenPipeError:
            pass
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            command("container", "rm", "-f", self.router)
            self.process.wait(timeout=5)
        finally:
            self.process.stdout.close()

    def uplink(self):
        bridge = self.project + "-uplink"
        command("network", "create", "--driver=bridge", "--ipv6=false", bridge)
        self.cleanup.callback(command, "network", "rm", bridge)
        return bridge

    def prepare_worker(self, role):
        holder = self.roles[role]
        device, border, client = LINKS[role]
        proof = self.helper(holder, f"""
assert [name for _, name in socket.if_nameindex()] == ['lo']
run('nft', '-f', '-', data={network.policy(self.resolver, self.protected, interface='gw0')!r})
print(os.stat('/proc/self/ns/net').st_ino)
""")
        self.helper(holder, f"""
with open('/proc/1/ns/net', 'rb') as peer:
    assert os.fstat(peer.fileno()).st_ino != os.stat('/proc/self/ns/net').st_ino == {int(proof)}
    run('ip', 'link', 'add', 'gw0', 'type', 'veth', 'peer', 'name', {device!r})
    run('ip', 'link', 'set', {device!r}, 'netns', f'/proc/self/fd/{{peer.fileno()}}', fds=(peer.fileno(),))
""", peer=self.router)
        self.helper(self.router, f"""
run('ip', '-4', 'addr', 'add', {border!r}, 'dev', {device!r})
run('ip', 'link', 'set', {device!r}, 'up')
""")
        self.helper(holder, f"""
run('ip', '-4', 'addr', 'add', {client!r}, 'dev', 'gw0')
run('ip', 'link', 'set', 'gw0', 'up')
run('ip', '-4', 'route', 'add', 'default', 'via', {border.split('/')[0]!r}, 'dev', 'gw0')
""")
        code = f"from pathlib import Path; from app.gateway_network import read_generation; print(read_generation(Path('/run/linkguard-gateway/{role}')))"
        for _ in range(20):
            observed = command("exec", holder, "python", "-B", "-c", code, check=False)
            if observed.returncode == 0:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError(f"Missing worker generation for {role}.")
        return dict(profile=network.PROFILE, namespace=int(proof), role=role, generation=observed.stdout.strip())

    def apply(self, nft):
        self.helper(self.router, f"run('nft', '-f', '-', data={nft!r})")

    def revoke(self):
        # Revoke at the perimeter first, including established flows in both directions.
        self.apply(f"flush set inet {network.PERIMETER} active")
        self.proofs({})

    def proofs(self, records):
        code = """
import json, os, sys
from pathlib import Path
records = json.load(sys.stdin)
directory = Path('/proofs')
for role in ('navigation', 'history'):
    path = directory / (role + '.json')
    if role in records:
        pending = path.with_suffix('.pending')
        pending.write_text(json.dumps(records[role]), encoding='ascii')
        pending.chmod(0o644)
        os.replace(pending, path)
    else:
        path.unlink(missing_ok=True)
directory.chmod(0o755)
"""
        command("run", "--rm", "-i", *SAFE, "--user=0:0", "--network=none",
                "--mount", self.mount("gateway-policy", "/proofs"), self.image, "-IB", "-c", code,
                source=json.dumps(records))

    def activate(self, records):
        self.proofs(records)
        active = ", ".join(f'"{device}"' for device, _, _ in LINKS.values())
        self.apply(f"add element inet {network.PERIMETER} active {{ {active} }}")

    def ingress(self, port):
        if not 1024 <= port <= 65535:
            raise ValueError("Expected an unprivileged loopback port.")
        name = self.project + "-ingress"
        bridge = name + "-local"
        command("network", "create", "--driver=bridge", "--ipv6=false", bridge)
        self.cleanup.callback(command, "network", "rm", bridge)
        # Wait without a listener until the isolated relay has reply-only egress.
        startup = """
import os, time
for _ in range(200):
    if os.path.exists('/ready/filtered'):
        os.execlp('python', 'python', '-B', '-m', 'app.gateway_ingress')
    time.sleep(0.1)
raise SystemExit(1)
"""
        command("run", "-d", *SAFE, "--name", name, "--network", bridge, "--no-healthcheck",
                "--publish", f"127.0.0.1:{port}:8443", "--user=21005:21004",
                "--tmpfs=/ready:rw,noexec,nosuid,nodev,size=4k,uid=21005,mode=0700",
                "--mount", self.mount("authority-socket", "/run/linkguard-consent") + ",readonly",
                self.image, "-IB", "-c", startup)
        self.cleanup.callback(command, "container", "rm", "-f", name, check=False)
        if command("port", name, "8443/tcp").stdout.strip() != f"127.0.0.1:{port}":
            raise RuntimeError("Unexpected HTTPS binding.")
        self.helper(name, f"run('nft', '-f', '-', data={network.INGRESS_POLICY!r})")
        command("exec", name, "python", "-IB", "-c", "open('/ready/filtered','x').close()")
        self.roles["ingress"] = name

    def healthy(self):
        if self.process.poll() is not None:
            return False
        return command("inspect", "--format", "{{.State.Running}}", *self.roles.values()).stdout.split() == ["true"] * len(self.roles)


def supervise(args, stopping):
    while not stopping.is_set():
        with tempfile.TemporaryDirectory(prefix="linkguard-single-") as temp, ExitStack() as cleanup:
            install = Installation(cleanup, Path(temp), args.image, args.nft_packages, args.resolver, args.protect)
            install.workloads(args.config, online=args.online)
            install.start_perimeter(install.uplink())
            records = {role: install.prepare_worker(role) for role in LINKS}
            if stopping.is_set():
                return
            install.activate(records)
            try:
                if args.https_port:
                    install.ingress(args.https_port)
                print(f"{install.project} ready (private gateway)", flush=True)
                while not stopping.wait(1) and install.healthy():
                    pass
            finally:
                if install.process.poll() is None:
                    install.revoke()
        if not stopping.is_set():
            print("A gateway component stopped. Recreating with fresh worker generations.", file=sys.stderr, flush=True)
            stopping.wait(2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--nft-packages", type=Path, required=True)
    parser.add_argument("--resolver", required=True)
    parser.add_argument("--protect", action="append", default=[])
    parser.add_argument("--online", action="store_true", help="Enable consented operations under the gateway policy.")
    parser.add_argument("--https-port", type=int, help="Optional HTTPS relay bound exclusively to 127.0.0.1.")
    args = parser.parse_args()
    info = args.config.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        parser.error("--config must be an owner-only Linux directory")
    stopping = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stopping.set())
    lock_path = args.config / ".gateway.lock"
    with os.fdopen(os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        supervise(args, stopping)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        # Compose diagnostics may include configuration values.
        raise SystemExit(f"Docker or a provisioning command failed ({error.returncode}).") from None
