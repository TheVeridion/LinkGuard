"""Exercise kernel policy in disposable, network-none Docker containers.

The runner never adds a Docker network, publishes a port, or mounts a host path.
All addresses belong to RFC 5737 or RFC 3849 documentation networks.
"""

import argparse
import base64
from contextlib import ExitStack
import json
from pathlib import Path
import re
import select
import shutil
import subprocess
import tempfile
import time
import uuid

from run import check, nft_command, report


HERE = Path(__file__).resolve().parent
IMAGE = "docker.io/library/python:3.13.18-slim-trixie@sha256:493c6c74ffc9a9c235ac232846b1fef2820e08dcdf3ac3218b31a9ca074ff66d"
DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
FLAGS = ("--rm", "--pull=never", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
         "--pids-limit=32", "--memory=96m", "--cpus=0.5", "--entrypoint=python")
KEEP_ALIVE = "import time; time.sleep(180)"
STATUS = """
import json, os, socket
from pathlib import Path
status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
caps = {name: int(status[name].strip(), 16) for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")}
print(json.dumps({"ns": os.stat("/proc/self/ns/net").st_ino, "uid": os.getuid(), "caps": caps,
                  "no_new_privs": status["NoNewPrivs"].strip(), "links": [name for _, name in socket.if_nameindex()]}))
"""
UNPACK = """
import base64, json, os, pathlib, socket, subprocess

for name, content in FILES.items():
    path = pathlib.Path("/lab") / name
    path.write_bytes(base64.b64decode(content))
    path.chmod(0o755)

def run(*args, data=None, ok=True, fds=()):
    env = {"PATH": "/lab:/usr/bin:/bin", "LD_LIBRARY_PATH": "/lab"}
    result = subprocess.run(args, input=data, text=True, capture_output=True, env=env, pass_fds=fds, timeout=8)
    if ok and result.returncode:
        raise RuntimeError(f"{args!r}: {result.stderr}")
    return result
"""
TCP = """
import json, socket, sys
address = sys.argv[1]
family = socket.AF_INET6 if ":" in address else socket.AF_INET
try:
    with socket.socket(family) as sock:
        sock.settimeout(3 if len(sys.argv) > 2 else 0.6)
        if family == socket.AF_INET:
            sock.setsockopt(socket.IPPROTO_IP, 10, 2)
        sock.connect((address, 8080))
        sock.sendall(b"x" * 12288)
        mtu = (socket.IPPROTO_IP, 14) if family == socket.AF_INET else (socket.IPPROTO_IPV6, 24)
        connected = sock.recv(16) == b"fixture"
        print(json.dumps({"connected": connected, "mtu": sock.getsockopt(*mtu)}), flush=True)
        if len(sys.argv) > 2 and sys.argv[2] == "active":
            for _ in sys.stdin:
                sock.sendall(b"x" * 12288)
                print(json.dumps({"connected": sock.recv(16) == b"fixture"}), flush=True)
except OSError as error:
    print(json.dumps({"connected": False, "errno": error.errno}), flush=True)
"""
SERVE = """
import selectors, socket, sys
with selectors.DefaultSelector() as listeners:
    for address in sys.argv[1:]:
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        sock = socket.socket(family)
        sock.bind((address, 8080))
        sock.listen()
        listeners.register(sock, selectors.EVENT_READ)
    while True:
        for key, _ in listeners.select():
            conn, _ = key.fileobj.accept()
            with conn:
                conn.settimeout(12)
                try:
                    with conn.makefile("rb") as reader:
                        while reader.read(12288) == b"x" * 12288:
                            conn.sendall(b"fixture")
                except OSError:
                    pass
"""
PROTECTED = "203.0.113.9"
ADDRESSES = ("198.51.100.2", "198.51.100.3", "2001:db8:21::2", "2001:db8:21::3", PROTECTED)
LOSS = """
table inet rc5_loss {
  set seen { type ipv4_addr; flags dynamic,timeout; timeout 10s; }
  counter first_syn {}
  chain input {
    type filter hook input priority filter; policy accept;
    ip saddr 192.0.2.2 ip daddr 198.51.100.2 tcp dport 8080 tcp flags & (syn | ack) == syn ip saddr != @seen add @seen { ip saddr } counter name first_syn drop
  }
}
"""
SOURCE_NAT = """
table ip rc5_snat {
  counter translated {}
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "fxr" ip saddr 192.0.2.2 ip daddr 198.51.100.3 tcp dport 8080 counter name translated snat to 198.51.100.1
  }
}
"""
POLICY = """
table inet rc5_runtime {
  set allowed4 { type ipv4_addr; flags interval; elements = { 198.51.100.0/28 }; }
  set allowed6 { type ipv6_addr; flags interval; elements = { 2001:db8:21::/64 }; }
  counter pmtu4 {}
  counter pmtu6 {}
  chain input {
    type filter hook input priority filter; policy drop;
    iifname "gw0" ct state established accept
    iifname "gw0" ip saddr 192.0.2.1 icmp type destination-unreachable icmp code frag-needed ct state related counter name pmtu4 accept
    iifname "gw0" ip6 saddr 2001:db8:10::1 icmpv6 type packet-too-big ct state related counter name pmtu6 accept
    iifname "gw0" ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
  }
  chain output {
    type filter hook output priority filter; policy drop;
    oifname "gw0" ip daddr @allowed4 tcp dport 8080 ct state { new, established } accept
    oifname "gw0" ip6 daddr @allowed6 tcp dport 8080 ct state { new, established } accept
    oifname "gw0" ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
  }
}
"""


def docker(*arguments, source=None, allowed_failure=False):
    result = subprocess.run((*DOCKER, *arguments), text=True, input=source, capture_output=True, timeout=30)
    if not allowed_failure:
        check(result.returncode == 0, f"{arguments[0]}: {result.stderr.strip()}")
    return result


def tool_payload(directory, packages):
    nft = Path(nft_command(directory, packages)[-1])
    ip = Path(shutil.which("ip") or "/usr/sbin/ip")
    files = {tool.name: tool for tool in (ip, nft)}
    for library in (directory / "usr/lib/x86_64-linux-gnu").glob("*.so.*"):
        files[library.name] = library
    libraries = ("bpf", "elf", "mnl", "cap", "z", "zstd", "xtables", "edit", "gmp", "jansson", "tinfo", "bsd", "md")
    path = Path("/lib/x86_64-linux-gnu")
    for item in path.glob("lib*.so.*"):
        if re.fullmatch(rf"lib({'|'.join(libraries)})\.so\.\d+", item.name):
            files[item.name] = item
    return {name: base64.b64encode(path.read_bytes()).decode("ascii") for name, path in files.items()}


class Trial:
    def __init__(self, stack, tools):
        self.stack = stack
        self.tools = tools
        self.prefix = f"rc5-egress-{uuid.uuid4().hex[:12]}"

    def start(self, role, network, source=KEEP_ALIVE, args=(), uid=10001, forwarding=False, image=IMAGE):
        name = f"{self.prefix}-{role}"
        sysctls = ("--sysctl=net.ipv4.ip_forward=1", "--sysctl=net.ipv6.conf.all.forwarding=1") if forwarding else ()
        docker("run", "-d", *FLAGS, f"--name={name}", f"--network={network}", f"--user={uid}:{uid}",
               *sysctls, image, "-I", "-B", "-c", source, *args)
        self.stack.callback(self.remove, name)
        return name

    @staticmethod
    def remove(name):
        # The daemon removes our --rm containers after stop, including after a test failure.
        result = docker("container", "rm", "-f", name, allowed_failure=True)
        check(result.returncode == 0 or "No such container" in result.stderr, result.stderr)

    @staticmethod
    def describe(name):
        return json.loads(docker("exec", name, "python", "-I", "-B", "-c", STATUS).stdout)

    def helper(self, target, body, *, admin=False, pid=None):
        capability = ("--cap-add=NET_ADMIN",) if admin else ()
        peer = (f"--pid=container:{pid}",) if pid else ()
        program = f"FILES = {self.tools!r}\n{UNPACK}\n{body}"
        result = docker("run", "-i", *FLAGS, f"--network=container:{target}", *peer, *capability,
                        "--tmpfs=/lab:rw,exec,mode=0755,size=24m", IMAGE, "-I", "-B", "-", source=program)
        return json.loads(result.stdout)


def inspect_empty(trial, holder):
    state = trial.describe(holder)
    check(state["links"] == ["lo"] and not any(state["caps"].values()), f"Unexpected holder: {state}")
    report("holder_empty", links=state["links"])
    no_cap = trial.helper(holder, f"""
r = run("nft", "-f", "-", data={POLICY!r}, ok=False)
print(json.dumps({{"exit": r.returncode, "permission_denied": "Operation not permitted" in r.stderr,
                  "diagnostic": r.stderr.splitlines()[0] if r.stderr else ""}}))
""")
    check(no_cap["exit"] != 0 and no_cap["permission_denied"], f"Missing nftables permission failure: {no_cap}")
    report("initializer_without_capability", **no_cap)
    with_cap = trial.helper(holder, f"""
before = [name for _, name in socket.if_nameindex()]
assert before == ["lo"]
assert "rc5_runtime" not in run("nft", "list", "tables").stdout
bad = run("nft", "-f", "-", data="table inet rc5_invalid {{", ok=False)
assert bad.returncode != 0
run("nft", "-f", "-", data={POLICY!r})
table = json.loads(run("nft", "-j", "list", "table", "inet", "rc5_runtime").stdout)["nftables"]
chains = [record["chain"] for record in table if "chain" in record]
assert len(chains) == 3 and all(chain["policy"] == "drop" for chain in chains)
print(json.dumps({{"before": before, "fresh_policy": True, "installed": True, "invalid_load_rejected": True,
                  "net_admin": int(pathlib.Path("/proc/self/status").read_text().split("CapEff:")[1].split()[0], 16)}}))
""", admin=True)
    check(with_cap["net_admin"] == 4096, f"Unexpected initializer caps: {with_cap}")
    report("policy_before_link", **with_cap)
    return state["ns"]


def link(trial, source, target, left, right):
    trial.helper(source, f"""
with open("/proc/1/ns/net", "rb") as namespace:
    assert os.fstat(namespace.fileno()).st_ino != os.stat("/proc/self/ns/net").st_ino
    run("ip", "link", "add", {left!r}, "type", "veth", "peer", "name", {right!r})
    run("ip", "link", "set", "dev", {right!r}, "netns", f"/proc/self/fd/{{namespace.fileno()}}", fds=(namespace.fileno(),))
print("{{}}")
""", admin=True, pid=target)


def configure(trial, target, interfaces, routes=()):
    trial.helper(target, f"""
for device, addresses in {interfaces!r}:
    for address in addresses:
        flags = ("nodad",) if ":" in address else ()
        run("ip", "addr", "add", address, "dev", device, *flags)
    run("ip", "link", "set", device, "up")
for device, destination, router in {routes!r}:
    family = "-6" if ":" in destination else "-4"
    run("ip", family, "route", "add", destination, "via", router, "dev", device)
for family in ("-4", "-6"):
    assert not run("ip", family, "route", "show", "default").stdout
print("{{}}")
""", admin=True)


def connection(actor, address, *mode):
    return json.loads(docker("exec", actor, "python", "-I", "-B", "-c", TCP, address, *mode).stdout)


def gateway_link(trial, holder, router):
    link(trial, holder, router, "gw0", "gwr")
    configure(trial, router, (("gwr", ("192.0.2.1/30", "2001:db8:10::1/64")),))
    configure(trial, holder, (("gw0", ("192.0.2.2/30", "2001:db8:10::2/64")),), (
        ("gw0", "198.51.100.0/28", "192.0.2.1"), ("gw0", "203.0.113.0/28", "192.0.2.1"),
        ("gw0", "2001:db8:21::/64", "2001:db8:10::1"),
    ))


def verify_routes(trial, holder):
    def change(old, new):
        trial.helper(holder, f"""
run("ip", "link", "set", {old!r}, "down")
run("ip", "link", "set", {old!r}, "name", {new!r})
run("ip", "link", "set", {new!r}, "up")
run("ip", "-4", "route", "replace", "198.51.100.0/28", "via", "192.0.2.1", "dev", {new!r})
route = json.loads(run("ip", "-4", "-j", "route", "get", "198.51.100.2").stdout)
assert route[0]["dev"] == {new!r}
print("{{}}")
""", admin=True)

    change("gw0", "changed0")
    try:
        check(not connection(holder, ADDRESSES[0])["connected"], "Unexpected traffic on interface with another name")
    finally:
        change("changed0", "gw0")
    check(connection(holder, ADDRESSES[0])["connected"], "Traffic did not resume on filtered interface")
    report("interface_change", blocked_with_other_name=True, recovered_after_restore=True)


def check_fixture_rule(trial, owner, gateway, policy, family, table, counter, endpoint, mode):
    trial.helper(owner, f"""
run("nft", "-f", "-", data={policy!r})
print("{{}}")
""", admin=True)
    try:
        result = connection(gateway, endpoint, mode)
        observed = trial.helper(owner, f"""
records = json.loads(run("nft", "-j", "list", "counter", {family!r}, {table!r}, {counter!r}).stdout)["nftables"]
print(json.dumps(next(item["counter"]["packets"] for item in records if "counter" in item)))
""", admin=True)
        check(result["connected"] and observed == 1, f"Unexpected {mode} result: {result}, {observed=}")
        report(mode, connected=True, packets=observed)
    finally:
        trial.helper(owner, f"""
run("nft", "delete", "table", {family!r}, {table!r})
print("{{}}")
""", admin=True)


def verify_mtu(trial, gateway, router):
    trial.helper(router, """
run("ip", "link", "set", "fxr", "mtu", "1280")
print("{}")
""", admin=True)
    try:
        results = [connection(gateway, address, "pmtud") for address in (ADDRESSES[0], ADDRESSES[2])]
        check(all(result == {"connected": True, "mtu": 1280} for result in results), f"PMTUD failed: {results}")
        counts = trial.helper(gateway, """
data = json.loads(run("nft", "-j", "list", "table", "inet", "rc5_runtime").stdout)["nftables"]
print(json.dumps({r["counter"]["name"]: r["counter"]["packets"] for r in data if "counter" in r}))
""", admin=True)
        check(counts["pmtu4"] > 0 and counts["pmtu6"] > 0, f"No related ICMP recorded: {counts}")
        report("pmtud", mtu=1280, **counts)
    finally:
        trial.helper(router, """
run("ip", "link", "set", "fxr", "mtu", "1500")
print("{}")
""", admin=True)


def verify_revocation(trial, holder, gateway, router):
    with subprocess.Popen((*DOCKER, "exec", "-i", gateway, "python", "-I", "-B", "-c", TCP, ADDRESSES[0], "active"),
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
        try:
            ready, _, _ = select.select([process.stdout], [], [], 5)
            check(ready and json.loads(process.stdout.readline())["connected"], "Active connection not ready")
            docker("stop", "--time=0", holder)
            reply = ""
            try:
                process.stdin.write("again\n")
                process.stdin.flush()
                ready, _, _ = select.select([process.stdout], [], [], 5)
                reply = process.stdout.readline() if ready else ""
            except BrokenPipeError:
                pass
            surviving = bool(reply and json.loads(reply)["connected"])
            report("after_holder_stop", established_flow_survives=surviving,
                   peer_link_survives="gwr" in trial.describe(router)["links"])
        finally:
            started = time.monotonic()
            trial.remove(gateway)
            process.wait(timeout=8)
    deadline = time.monotonic() + 4
    while "gwr" in trial.describe(router)["links"] and time.monotonic() < deadline:
        time.sleep(0.05)
    check("gwr" not in trial.describe(router)["links"], "Peer retained a veth after closing namespace holders")
    report("after_gateway_removal", active_client_exited=True, peer_link_removed=True,
           elapsed_ms=round((time.monotonic() - started) * 1000))


def verify_single_owner(trial, gateway, router):
    # The workload owns the network namespace. An initializer already joined and
    # exited. Stopping the workload must revoke its own established connection.
    with subprocess.Popen((*DOCKER, "exec", "-i", gateway, "python", "-I", "-B", "-c", TCP, ADDRESSES[0], "active"),
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
        try:
            ready, _, _ = select.select([process.stdout], [], [], 5)
            check(ready and json.loads(process.stdout.readline())["connected"], "Owner connection not ready")
            started = time.monotonic()
            docker("stop", "--time=0", gateway)
            process.wait(timeout=5)
        finally:
            trial.remove(gateway)
    deadline = time.monotonic() + 4
    while "gwr" in trial.describe(router)["links"] and time.monotonic() < deadline:
        time.sleep(0.05)
    check("gwr" not in trial.describe(router)["links"], "Exclusive owner left a veth reference")
    report("single_namespace_owner_stop", active_client_exited=True, peer_link_removed=True,
           elapsed_ms=round((time.monotonic() - started) * 1000))


def run_trial(stack, tools):
    trial = Trial(stack, tools)
    holder = trial.start("holder", "none")
    original_namespace = inspect_empty(trial, holder)
    gateway = trial.start("gateway", f"container:{holder}")
    state = trial.describe(gateway)
    check(state["ns"] == original_namespace and state["uid"] == 10001 and state["no_new_privs"] == "1"
          and not any(state["caps"].values()) and state["links"] == ["lo"], f"Unexpected gateway: {state}")
    report("gateway_unprivileged", shared_namespace=True, uid=state["uid"], links_before_attach=state["links"])
    router = trial.start("router", "none", forwarding=True, uid=0)
    peer = trial.start("fixture-holder", "none", uid=0)
    gateway_link(trial, holder, router)
    link(trial, router, peer, "fxr", "fx0")
    configure(trial, router, (("fxr", ("198.51.100.1/28", "203.0.113.1/28", "2001:db8:21::1/64")),))
    configure(trial, peer, (("fx0", ("198.51.100.2/28", "198.51.100.3/28", "203.0.113.9/28",
                                      "2001:db8:21::2/64", "2001:db8:21::3/64")),), (
        ("fx0", "192.0.2.0/30", "198.51.100.1"), ("fx0", "2001:db8:10::/64", "2001:db8:21::1"),
    ))
    fixtures = trial.start("fixtures", f"container:{peer}", SERVE, ADDRESSES)
    backend = trial.start("backend", "none")
    for address in ADDRESSES:
        check(connection(fixtures, address)["connected"], f"Fixture {address} did not respond")
        observed = connection(gateway, address)
        check(observed["connected"] == (address != PROTECTED), f"Policy failed for {address}: {observed}")
        check(not connection(backend, address)["connected"], f"Backend reached {address}")
    report("synthetic_connections", ipv4_allowed=2, ipv6_allowed=2, protected_denied=True, backend_denied=5)
    check_fixture_rule(trial, peer, gateway, LOSS, "inet", "rc5_loss", "first_syn", ADDRESSES[0], "retransmission")
    check_fixture_rule(trial, router, gateway, SOURCE_NAT, "ip", "rc5_snat", "translated", ADDRESSES[1], "source_nat")
    verify_mtu(trial, gateway, router)
    verify_routes(trial, holder)
    trial.remove(gateway)
    gateway = trial.start("gateway-restart", f"container:{holder}")
    check(trial.describe(gateway)["ns"] == original_namespace
          and connection(gateway, ADDRESSES[0])["connected"]
          and not connection(gateway, PROTECTED)["connected"], "Policy did not survive gateway restart")
    report("gateway_restarted", existing_namespace=True, policy_preserved=True)
    verify_revocation(trial, holder, gateway, router)
    replacement = trial.start("replacement", "none")
    # Namespace inode numbers can be reused after the last live reference disappears.
    # A fresh holder has no filter or veth, while the router already observed peer removal.
    inspect_empty(trial, replacement)
    gateway_link(trial, replacement, router)
    check(connection(replacement, ADDRESSES[0])["connected"] and connection(replacement, ADDRESSES[2])["connected"]
          and not connection(replacement, ADDRESSES[-1])["connected"], "Policy failed on replacement namespace")
    report("namespace_recreated", new_namespace=True, policy_restored=True)
    verify_single_owner(trial, replacement, router)
    return trial.prefix


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nft-packages", type=Path, required=True)
    opts = parser.parse_args()
    docker("image", "inspect", IMAGE)
    engine = docker("version", "--format", "{{.Server.Version}} {{.Server.KernelVersion}}").stdout.strip()
    report("docker_engine", version=engine)
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="rc5-runtime-")))
        tools = tool_payload(directory, opts.nft_packages)
        prefix = run_trial(stack, tools)
    remaining = docker("ps", "-a", "--filter", f"name={prefix}", "--format", "{{.Names}}").stdout.strip()
    check(not remaining, f"Containers lingered after cleanup: {remaining}")
    report("completed", cleaned=True)


if __name__ == "__main__":
    main()
