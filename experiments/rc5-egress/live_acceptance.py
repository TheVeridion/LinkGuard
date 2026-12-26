"""Provision and verify the disposable online roles before starting the HTTP profile."""

from datetime import datetime, timezone, timedelta
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import time

from bridge_acceptance import apply_policy, egress_policy, host_ip
from docker_runtime import DOCKER, Trial, docker, tool_payload


STAGES = {
    "redirect": {"navigation": ({"httpbingo.org"}, ["redirect", "terminal"])},
    "reputation": {
        "navigation": ({"rdap.verisign.com"}, ["rdap"]),
        "history": ({"example.com", "www.virustotal.com", "urlscan.io"}, ["vt", "urlscan_search", "urlscan_result"]),
    },
    "histories": {
        "history": ({"example.com", "www.virustotal.com", "urlscan.io"}, ["vt", "urlscan_search", "urlscan_result"]),
    },
    "virustotal": {
        "history": ({"example.com", "www.virustotal.com"}, ["vt"]),
    },
}
CREDENTIALS = {name: ("virustotal", "urlscan") for name in ("reputation", "histories")}
CREDENTIALS["virustotal"] = ("virustotal",)
FIXTURE = """
import socket
s = socket.socket()
s.bind(("0.0.0.0", 443))
s.listen(8)
while True:
    peer, _ = s.accept()
    with peer:
        peer.sendall(b"fixture")
"""
PROBE = """
import json, socket, sys
try:
    with socket.create_connection((sys.argv[1], 443), timeout=0.4) as stream:
        print(json.dumps(stream.recv(8) == b"fixture"))
except OSError:
    print("false")
"""


def read_credentials(directory, names, *, check_only=False):
    if directory is None:
        raise ValueError("A private credentials directory is required for reputation.")
    metadata = directory.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
        raise ValueError("The credentials directory must belong to this user and be private.")
    result = {}
    for name in names:
        path = directory / name
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError(f"Private regular file with mode 0600 required for {name}.")
        if not check_only:
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "r", encoding="ascii") as file:
                actual = os.fstat(file.fileno())
                if ((actual.st_dev, actual.st_ino) != (info.st_dev, info.st_ino)
                        or actual.st_uid != os.getuid() or stat.S_IMODE(actual.st_mode) != 0o600):
                    raise ValueError(f"Credential file changed while opening {name}.")
                value = file.read(259).strip()
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,256}", value):
                raise ValueError(f"Invalid credential format for {name}.")
            result[name] = value
    return result


def prepare_project(original, stage, config_path):
    config = json.loads(docker(*original[3:], "config", "--format", "json").stdout)
    if stage == "reputation":
        catalog = json.loads((Path(__file__).resolve().parents[2] / "app/data/rdap-dns.json").read_text(encoding="utf-8"))
        published = datetime.fromisoformat(catalog["publication"])
        if not timedelta() <= datetime.now(timezone.utc) - published <= timedelta(days=120):
            raise ValueError("The RDAP snapshot date requires operator review.")
    config["networks"] = {}
    for role, service in config["services"].items():
        service["command"] = ["python", "-B", "-c", "import time; time.sleep(900)"]
        service.pop("depends_on", None)
        service["healthcheck"] = {"disable": True}
        if role in STAGES[stage]:
            name = f"{config['name']}-{role}"
            config["networks"][role] = {"name": name, "driver": "bridge", "enable_ipv6": False}
            service.pop("network_mode", None)
            service["networks"] = {role: None}
            service.setdefault("environment", {})["LINKGUARD_CONNECTION_IP_FAMILIES"] = "ipv4"
        if role == "history":
            service["tmpfs"] = ["/run/linkguard-secrets:uid=21002,gid=21004,mode=0700,size=16k"]
    config_path.write_text(json.dumps(config), encoding="utf-8")
    config_path.chmod(0o600)
    return (*original[:-1], str(config_path)), {role: spec["name"] for role, spec in config["networks"].items()}


def discovered(hosts):
    result = {}
    for host in sorted(hosts):
        answers = {str(ipaddress.ip_address(item[4][0])) for item in socket.getaddrinfo(host, 443,
                                                                                      type=socket.SOCK_STREAM)}
        if not answers or len(answers) > 32 or any(
            not ipaddress.ip_address(value).is_global or ipaddress.ip_address(value).is_multicast for value in answers
        ):
            raise ValueError("DNS returned an out-of-scope or excessive address set.")
        result[host] = sorted(answers)
    return result


def launch(compose, names, stage, packages, room, clean, *, preflight=False):
    config = {
        role: {"addresses": discovered(scope[0]), "operations": scope[1]} for role, scope in STAGES[stage].items()
    }
    trial = Trial(clean, tool_payload(room / "nft", packages))
    # The containers have only an inert process at this point, with no grant keys in memory.
    docker(*compose[3:], "start")
    holders = {role: docker(*compose[3:], "ps", "--quiet", role).stdout.strip()
               for role in ("navigation", "history", "backend", "authority")}
    for role, bridge in names.items():
        fixture = trial.start(f"fixture-{role}", bridge, FIXTURE)
        target = host_ip(fixture, bridge)
        holder = holders[role]
        args = ("exec", holder, "python", "-I", "-B", "-c", PROBE, target)
        for _ in range(10):
            if json.loads(docker(*args).stdout):
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("Protected fixture did not respond to its positive control.")
        addresses = [value for group in config[role]["addresses"].values() for value in group
                     if ipaddress.ip_address(value).version == 4]
        rules = apply_policy(trial, holder, egress_policy(sorted(set(addresses)), 443))
        if sum(item.get("chain", {}).get("policy") == "drop" for item in rules) != 3 or json.loads(docker(*args).stdout):
            raise RuntimeError("Namespace policy or negative check failed.")
        status = trial.describe(holder)
        if status["uid"] not in (21001, 21002) or any(status["caps"].values()) or status["no_new_privs"] != "1":
            raise RuntimeError("Unexpected worker privileges.")
        print(json.dumps({"worker": role, "protected_fixture": "blocked", "allowed_ipv4": len(set(addresses)),
                          "ipv6": "blocked", "operating_capabilities": 0}), flush=True)
    if preflight:
        return
    for role in {"navigation", "history"} - config.keys():
        config[role] = {"addresses": {}, "operations": []}
    source = Path(__file__).with_name("live_profile.py").read_text(encoding="utf-8")
    for role, holder in holders.items():
        process = subprocess.Popen((*DOCKER, "exec", "-i", holder, "python", "-B", "-c", source, role),
                                   stdin=subprocess.PIPE, text=True)
        clean.callback(_stop, process)
        with process.stdin as pipe:
            json.dump(config.get(role, {}), pipe)
    return holders


def stage_credentials(holder, directory, names):
    try:
        read_credentials(directory, names, check_only=True)
        values = read_credentials(directory, names)
    except FileNotFoundError:
        return False
    docker("exec", "-i", holder, "python", "-I", "-B", "-c", """
import json, os, pathlib, sys
keys = json.load(sys.stdin)
expected = set(sys.argv[1:])
if os.getuid() != 21002 or not expected or not expected <= {"virustotal", "urlscan"} or set(keys) != expected:
    raise SystemExit(1)
for name, value in keys.items():
    path = pathlib.Path("/run/linkguard-secrets") / name
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w", encoding="ascii") as out:
        out.write(value)
""", *names, source=json.dumps(values))
    return True


def _stop(process):
    if process.poll() is None:
        process.terminate()
        process.wait(timeout=5)
