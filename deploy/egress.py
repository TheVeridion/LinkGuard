"""Host-side containment for the dedicated LinkGuard RC5 Docker deployment."""

import argparse
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import fcntl
import hashlib
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import struct
import subprocess
import sys
import time


TABLE = "linkguard_rc5"
NS_TABLE = "linkguard_rc5_dns"
BACKEND_UID = 10001
LEASE_SECONDS = 4
RENEW_INTERVAL = 0.5
MIN_REMAINING = 1
COMMAND_TIMEOUT = 0.15
MUTATION_TIMEOUT = 2
CHALLENGE = re.compile(rb"LINKGUARD-EGRESS/1 [0-9a-f]{32}\n")
PRIVATE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
BLOCKED = PRIVATE + (
    "0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class Policy:
    backend_bridge: str
    edge_bridge: str
    uplink: str
    backend_ipv4: str
    edge_ipv4: str
    resolver_ipv4: str
    protected_ipv4: tuple

    @classmethod
    def parse(cls, raw):
        if not isinstance(raw, dict) or raw.keys() != cls.__annotations__.keys():
            raise ValueError("unexpected policy fields")
        interfaces = [raw[name] for name in ("backend_bridge", "edge_bridge", "uplink")]
        if any(not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", name)
               or name == "lo" for name in interfaces) or len(set(interfaces)) != 3:
            raise ValueError("expected three distinct interface names")
        keys = ("backend_ipv4", "edge_ipv4", "resolver_ipv4")
        addresses = [IPv4Address(raw[key]) for key in keys if isinstance(raw[key], str)]
        if len(addresses) != 3 or len(set(addresses)) != 3:
            raise ValueError("expected three distinct IPv4 addresses")
        if any(not any(address in IPv4Network(net) for net in PRIVATE) for address in addresses[:2]):
            raise ValueError("container IPv4 addresses must be private")
        site = raw["protected_ipv4"]
        if not isinstance(site, list) or not 1 <= len(site) <= 128 or any(not isinstance(net, str) for net in site):
            raise ValueError("list site IPv4 ranges explicitly")
        protected = tuple(sorted({str(IPv4Network(net)) for net in site}))
        if any(addresses[2] in IPv4Network(net) for net in (*BLOCKED, *protected)):
            raise ValueError("resolver falls in a denied IPv4 range")
        return cls(*interfaces, *(str(address) for address in addresses), protected)

    @property
    def digest(self):
        return digest([asdict(self), self.host_rules(1), namespace_rules(), LEASE_SECONDS])

    def host_rules(self, mark):
        return self.inet_rules(mark) + self.bridge_rules()

    def inet_rules(self, mark):
        back, edge, wan = (json.dumps(name) for name in (self.backend_bridge, self.edge_bridge, self.uplink))
        backend, edge_ip, dns = self.backend_ipv4, self.edge_ipv4, self.resolver_ipv4
        denied = ", ".join(sorted(set((*BLOCKED, *self.protected_ipv4))))
        start = f"ct state new ct mark 0 ct mark set {mark} accept"
        established = f"ct state established ct mark {mark} accept"
        syn = "tcp flags & (fin | syn | rst | ack) == syn"
        leave = f"iifname {back} oifname {wan} iifname @live ip saddr {backend}"
        enter = f"iifname {wan} oifname {back} oifname @live ip daddr {backend}"
        edge_out = f"oifname {edge} oifname @live ip daddr {edge_ip} tcp dport 8080 ct direction original"
        routed = "ip daddr != @blocked fib daddr type unicast"
        ports = "tcp dport 443"
        return f"""table inet {TABLE} {{
  set blocked {{ type ipv4_addr; flags interval; auto-merge; elements = {{ {denied} }}; }}
  set live {{ type ifname; flags timeout; }}
  chain input {{
    type filter hook input priority -10; policy accept;
    iifname {edge} iifname @live ip saddr {edge_ip} tcp sport 8080 ct direction reply {established}
    iifname {{ {back}, {edge} }} drop
  }}
  chain output {{
    type filter hook output priority -10; policy accept;
    {edge_out} {syn} {start}
    {edge_out} {established}
    oifname {{ {back}, {edge} }} drop
  }}
  chain forward {{
    type filter hook forward priority -10; policy accept;
    {leave} {routed} {ports} ct direction original {syn} {start}
    {leave} {routed} {ports} ct direction original {established}
    {leave} ip daddr {dns} fib daddr type unicast tcp dport 53 ct direction original {syn} {start}
    {leave} ip daddr {dns} fib daddr type unicast tcp dport 53 ct direction original {established}
    {leave} ip daddr {dns} fib daddr type unicast udp dport 53 ct direction original {start}
    {leave} ip daddr {dns} fib daddr type unicast udp dport 53 ct direction original ct state new ct mark {mark} accept
    {leave} ip daddr {dns} fib daddr type unicast udp dport 53 ct direction original {established}
    {enter} ct direction reply {established}
    iifname {{ {back}, {edge} }} drop
    oifname {{ {back}, {edge} }} drop
  }}
}}
"""

    def bridge_rules(self):
        bridges = ", ".join(json.dumps(name) for name in (self.backend_bridge, self.edge_bridge))
        return f"""table bridge {TABLE} {{
  chain forward {{
    type filter hook forward priority -300; policy accept;
    meta ibrname {{ {bridges} }} drop
    meta obrname {{ {bridges} }} drop
  }}
}}
"""

    def lease_command(self, operation):
        suffix = f" timeout {LEASE_SECONDS}s" if operation == "add" else ""
        elements = ", ".join(json.dumps(name) + suffix for name in (self.backend_bridge, self.edge_bridge))
        return f"{operation} element inet {TABLE} live {{ {elements} }}\n"


def namespace_rules():
    # Output runs before Docker's embedded DNS DNAT.
    return f"""table inet {NS_TABLE} {{
  set live {{ type ifname; flags timeout; }}
  chain output {{
    type filter hook output priority -150; policy accept;
    ip daddr 127.0.0.11 drop
    meta nfproto ipv6 drop
    oifname "eth0" oifname @live accept
    oifname != "lo" drop
  }}
  chain input {{
    type filter hook input priority -10; policy accept;
    meta nfproto ipv6 drop
    iifname "eth0" iifname @live accept
    iifname != "lo" drop
  }}
}}
"""


def namespace_lease(operation):
    suffix = f" timeout {LEASE_SECONDS}s" if operation == "add" else ""
    return f'{operation} element inet {NS_TABLE} live {{ "eth0"{suffix} }}\n'


def kernel_view(objects, table=TABLE):
    """Return the semantic rules as exported by the kernel, plus independent lease state."""
    normalized = []
    leases = {}
    for entry in objects:
        (kind, raw), = entry.items()
        if kind == "flowtable":
            raise ValueError("flowtable present in policy namespace")
        if raw.get("table") != table and (kind != "table" or raw.get("name") != table):
            continue
        fields = {key: value for key, value in raw.items() if key != "handle"}
        if kind == "set" and raw["family"] == "inet" and raw["name"] == "live":
            for element in fields.pop("elem", []):
                record = element["elem"]
                if record["val"] in leases or type(record["expires"]) is not int:
                    raise ValueError("unexpected policy lease encoding")
                leases[record["val"]] = record["expires"]
        normalized.append({kind: fields})
    return digest(normalized), leases


def run_command(args, command=None, *, timeout=COMMAND_TIMEOUT, pass_fds=()):
    try:
        return subprocess.run(
            args, input=command, text=True, capture_output=True, check=True,
            timeout=timeout, pass_fds=pass_fds,
        ).stdout
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"{args[0]} failed: {exc.stderr.strip()}") from exc


@contextmanager
def namespace_command(pid, identity=None):
    if pid is None:
        yield [], ()
        return
    fd = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY)
    try:
        current = os.fstat(fd)
        if identity is not None and [current.st_dev, current.st_ino] != identity:
            raise ValueError("container network namespace changed")
        yield ["nsenter", f"--net=/proc/self/fd/{fd}", "--"], (fd,)
    finally:
        os.close(fd)


def kernel_objects(args, *, pid=None, identity=None):
    with namespace_command(pid, identity) as (prefix, descriptors):
        return json.loads(run_command([*prefix, "nft", "-j", *args], pass_fds=descriptors))["nftables"]


def nft(command=None, *, pid=None, view=TABLE, identity=None):
    if command is not None:
        with namespace_command(pid, identity) as (prefix, descriptors):
            run_command([*prefix, "nft", "-f", "-"], command, timeout=MUTATION_TIMEOUT, pass_fds=descriptors)
        return None
    objects = kernel_objects(["list", "ruleset"], pid=pid, identity=identity)
    shape, leases = kernel_view(objects, view)
    tables = {entry["table"]["family"] for entry in objects if entry.get("table", {}).get("name") == view}
    return shape, leases, tables


def peer_uid(connection):
    return struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


def answer(connection, uid, policy_digest, verify):
    connection.settimeout(0.07)
    try:
        if peer_uid(connection) != uid:
            return
        deadline = time.monotonic() + 0.07
        line = b""
        while len(line) < 53 and not line.endswith(b"\n"):
            connection.settimeout(max(0.001, deadline - time.monotonic()))
            if time.monotonic() >= deadline:
                return
            chunk = connection.recv(53 - len(line))
            if not chunk:
                return
            line += chunk
        if CHALLENGE.fullmatch(line):
            with verify() as verified:
                if verified:
                    connection.sendall(line[:-1] + b" " + policy_digest.encode("ascii") + b"\n")
    except OSError:
        return


def namespace_id(pid):
    if type(pid) is not int or pid <= 1:
        raise ValueError("invalid container PID")
    identity = os.stat(f"/proc/{pid}/ns/net")
    return [identity.st_dev, identity.st_ino]


def endpoint(pid, address):
    identity = namespace_id(pid)
    if identity == namespace_id(os.getpid()):
        raise ValueError("container must have its own network namespace")
    with namespace_command(pid, identity) as (prefix, descriptors):
        data = json.loads(run_command([*prefix, "ip", "-j", "address", "show"], pass_fds=descriptors))
    links = [link for link in data if link["ifname"] != "lo"]
    if len(links) != 1 or links[0]["ifname"] != "eth0" or type(links[0].get("link_index")) is not int:
        raise ValueError("container must have exactly one veth endpoint named eth0")
    entries = [entry for entry in links[0]["addr_info"] if entry["scope"] == "global"]
    if [(entry["family"], entry["local"]) for entry in entries] != [("inet", address)]:
        raise ValueError("unexpected container interface address")
    return {"pid": pid, "id": identity, "port": links[0]["link_index"]}


def topology(policy, endpoints):
    links = json.loads(run_command(["ip", "-j", "-d", "link", "show"]))
    by_name = {link["ifname"]: link for link in links}
    bridges = (policy.backend_bridge, policy.edge_bridge)
    for name, bound in zip(bridges, endpoints):
        bridge = by_name.get(name, {})
        ports = [link for link in links if link.get("master") == name]
        if (bridge.get("linkinfo", {}).get("info_kind") != "bridge" or len(ports) != 1
                or ports[0]["ifindex"] != bound["port"]
                or ports[0].get("linkinfo", {}).get("info_kind") != "veth"
                or namespace_id(bound["pid"]) != bound["id"]):
            raise ValueError("unexpected managed bridge topology")
    uplink = by_name.get(policy.uplink, {})
    if "UP" not in uplink.get("flags", []) or "master" in uplink:
        raise ValueError("uplink missing, down or attached to a bridge")
    return [by_name[name]["ifindex"] for name in (*bridges, policy.uplink)]


def lease_valid(expected, leases, live):
    if not live:
        return not leases
    return set(leases) == expected and all(MIN_REMAINING <= remaining <= LEASE_SECONDS for remaining in leases.values())


class Controller:
    def __init__(self, directory):
        self.directory = directory
        self.proof = directory / "proof"
        self.statefile = directory / "state.json"

    def ensure_directory(self, path, mode):
        entry = path.lstat()
        if not stat.S_ISDIR(entry.st_mode) or entry.st_uid != 0 or stat.S_IMODE(entry.st_mode) != mode:
            raise ValueError(f"invalid owner or mode for {path}")

    @contextmanager
    def lock(self, name="lock"):
        self.ensure_directory(self.directory, 0o700)
        fd = os.open(self.directory / name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield

    def save(self, state):
        temp = self.directory / "state.tmp"
        with temp.open("w", encoding="utf-8") as destination:
            json.dump(state, destination)
        temp.replace(self.statefile)

    def load(self):
        state = json.loads(self.statefile.read_text(encoding="utf-8"))
        return state, Policy.parse(state["policy"])

    def install(self, raw):
        policy = Policy.parse(raw)
        self.directory.mkdir(mode=0o700, exist_ok=True)
        with self.lock():
            if self.statefile.exists() or nft()[2]:
                raise ValueError("existing policy or kernel table; use status or rollback")
            self.proof.mkdir(mode=0o750, exist_ok=True)
            self.ensure_directory(self.proof, 0o750)
            os.chown(self.proof, 0, BACKEND_UID)
            resolver = self.directory / "resolv.conf"
            resolver.write_text(f"nameserver {policy.resolver_ipv4}\noptions timeout:1 attempts:1\n", encoding="ascii")
            resolver.chmod(0o644)
            mark = secrets.randbelow(0xFFFFFFFF) + 1
            state = {"phase": "installing", "policy": raw, "digest": policy.digest, "host": None}
            self.save(state)
            nft(policy.host_rules(mark))
            shape, lease, families = nft()
            if lease or families != {"inet", "bridge"}:
                raise ValueError("kernel did not install both closed policy tables")
            state.update(phase="installed", host=shape)
            self.save(state)
        return policy.digest

    def bind(self, backend_pid, edge_pid):
        state, policy = self.load()
        shape, lease, families = nft()
        if state["phase"] != "installed" or lease or families != {"inet", "bridge"}:
            raise ValueError("only an installed, closed policy can be activated")
        if shape != state["host"] or policy.digest != state["digest"]:
            raise ValueError("installed policy differs from the approved policy")
        ends = [endpoint(backend_pid, policy.backend_ipv4), endpoint(edge_pid, policy.edge_ipv4)]
        if ends[0]["id"] == ends[1]["id"]:
            raise ValueError("backend and edge network namespaces must be distinct")
        links = topology(policy, ends)
        for entry in ends:
            target = {"pid": entry["pid"], "identity": entry["id"]}
            if nft(view=NS_TABLE, **target)[2]:
                raise ValueError("container already has a managed rule table")
            nft(namespace_rules(), **target)
            shape, leases, families = nft(view=NS_TABLE, **target)
            if leases or families != {"inet"}:
                raise ValueError("container namespace guard missing or changed")
            entry["shape"] = shape
        state.update(phase="active", endpoints=ends, links=links)
        self.verify(state, policy, live=False)
        self.save(state)
        try:
            for entry in ends:
                nft(namespace_lease("add"), pid=entry["pid"], identity=entry["id"])
            nft(policy.lease_command("add"))
        except (OSError, RuntimeError, subprocess.SubprocessError):
            self.revoke_locked(state)
            raise
        return state, policy

    def verify(self, state, policy, *, live=True):
        if state["phase"] != "active" or policy.digest != state["digest"]:
            raise ValueError("policy inactive or identity differs")
        if topology(policy, state["endpoints"]) != state["links"]:
            raise ValueError("interface identity changed")
        for entry in state["endpoints"]:
            shape, leases, families = nft(pid=entry["pid"], view=NS_TABLE, identity=entry["id"])
            if shape != entry["shape"] or families != {"inet"} or not lease_valid({"eth0"}, leases, live):
                raise ValueError("container's live kernel guard differs")
        shape, leases, families = nft()
        if shape != state["host"] or families != {"inet", "bridge"}:
            raise ValueError("live host kernel policy differs")
        if not lease_valid({policy.backend_bridge, policy.edge_bridge}, leases, live):
            raise ValueError("live lease missing, expired or inconsistent")
        return True

    @contextmanager
    def check_active(self):
        with self.lock():
            state, policy = self.load()
            yield self.verify(state, policy)

    def renew(self):
        with self.lock():
            state, policy = self.load()
            self.verify(state, policy)
            for entry in state["endpoints"]:
                nft(namespace_lease("delete") + namespace_lease("add"), pid=entry["pid"], identity=entry["id"])
            nft(policy.lease_command("delete") + policy.lease_command("add"))

    def serve(self, backend_pid, edge_pid):
        path = self.proof / "policy.sock"
        with self.lock("emitter.lock"), socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            with self.lock():
                self.ensure_directory(self.proof, 0o750)
                state, policy = self.bind(backend_pid, edge_pid)
                try:
                    server.bind(str(path))
                    os.chown(path, 0, BACKEND_UID)
                    path.chmod(0o660)
                    server.listen(8)
                except OSError:
                    self.revoke_locked(state)
                    raise
            try:
                expiry = time.monotonic() + RENEW_INTERVAL
                while True:
                    if time.monotonic() >= expiry:
                        self.renew()
                        expiry = time.monotonic() + RENEW_INTERVAL
                    server.settimeout(max(0.001, expiry - time.monotonic()))
                    try:
                        connection, _ = server.accept()
                    except TimeoutError:
                        continue
                    with connection:
                        answer(connection, BACKEND_UID, policy.digest, self.check_active)
            finally:
                try:
                    self.revoke()
                finally:
                    path.unlink(missing_ok=True)

    def revoke_locked(self, state):
        state["phase"] = "revoked"
        self.save(state)
        errors = []
        scopes = [(None, TABLE), *((entry, NS_TABLE) for entry in state.get("endpoints", []))]
        for entry, table in scopes:
            pid = entry["pid"] if entry else None
            identity = entry["id"] if entry else None
            try:
                if entry and namespace_id(pid) != entry["id"]:
                    continue
                tables = kernel_objects(["list", "tables"], pid=pid, identity=identity)
                if not any(item.get("table", {}).get("name") == table
                           and item["table"]["family"] == "inet" for item in tables):
                    continue
                nft(f"flush set inet {table} live\n", pid=pid, identity=identity)
                if nft(pid=pid, view=table, identity=identity)[1]:
                    errors.append("kernel lease could not be emptied")
            except FileNotFoundError:
                if pid is None or Path(f"/proc/{pid}/ns/net").exists():
                    errors.append("kernel scope could not be reached")
            except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
                errors.append(str(exc))
        if errors:
            raise RuntimeError("could not confirm immediate revocation in every scope: " + "; ".join(errors))

    def revoke(self):
        with self.lock():
            state, _ = self.load()
            self.revoke_locked(state)

    def status(self):
        with self.lock():
            state, policy = self.load()
            shape, leases, families = nft()
            result = {"phase": state["phase"], "digest": policy.digest, "host_match":
                      shape == state["host"] and families == {"inet", "bridge"}, "lease_seconds": leases}
            if state["phase"] == "active":
                result["proof_eligible"] = self.verify(state, policy)
            return result

    def rollback(self):
        with self.lock("emitter.lock"), self.lock():
            state, policy = self.load()
            if state["phase"] != "revoked":
                raise ValueError("revoke the policy before rollback")
            links = json.loads(run_command(["ip", "-j", "link", "show"]))
            if {link["ifname"] for link in links} & {policy.backend_bridge, policy.edge_bridge}:
                raise ValueError("remove the dedicated Docker networks before rollback")
            for entry in state.get("endpoints", []):
                path = Path(f"/proc/{entry['pid']}/ns/net")
                if path.exists() and namespace_id(entry["pid"]) == entry["id"]:
                    raise ValueError("stop both managed containers before rollback")
            _, _, families = nft()
            if not families <= {"inet", "bridge"}:
                raise ValueError("unexpected policy table families")
            if families:
                nft("".join(f"delete table {family} {TABLE}\n" for family in sorted(families)))
            (self.proof / "policy.sock").unlink(missing_ok=True)
            self.statefile.unlink()
            (self.directory / "resolv.conf").unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, default=Path("/run/linkguard-rc5"))
    commands = parser.add_subparsers(dest="command", required=True)
    for action in ("digest", "install"):
        commands.add_parser(action).add_argument("policy", type=Path)
    activation = commands.add_parser("serve")
    activation.add_argument("--backend-pid", type=int, required=True)
    activation.add_argument("--edge-pid", type=int, required=True)
    for action in ("status", "revoke", "rollback"):
        commands.add_parser(action)
    args = parser.parse_args()
    controller = Controller(args.state)
    if args.command != "digest" and os.geteuid() != 0:
        parser.exit(1, "administrative operation requires root\n")
    try:
        if args.command == "digest":
            print(Policy.parse(json.loads(args.policy.read_text(encoding="utf-8"))).digest)
        elif args.command == "install":
            print(controller.install(json.loads(args.policy.read_text(encoding="utf-8"))))
        elif args.command == "serve":
            controller.serve(args.backend_pid, args.edge_pid)
        elif args.command == "status":
            print(json.dumps(controller.status(), sort_keys=True))
        else:
            getattr(controller, args.command)()
    except KeyboardInterrupt:
        return 1
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"egress policy operation failed: {exc}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
