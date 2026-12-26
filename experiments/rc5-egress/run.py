"""Run the RC5 fixture experiment inside a fresh Linux network namespace."""

import argparse
from contextlib import ExitStack
import errno
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
import time

from actors import BACKEND_UID, EDGE_UID, FIXTURES, FIXTURE_UID, GATEWAY_UID


HERE = Path(__file__).resolve().parent
ACTOR = [sys.executable, "-I", "-B", str(HERE / "actors.py")]
NFT_PACKAGES = {
    "libnftables1_1.0.9-1ubuntu0.1_amd64.deb": "fcaee001747a6adaa0cd9337fef437b3aa7a7a6d5246b62fbd4784d3d6a5009e",
    "libnftnl11_1.2.6-2build1_amd64.deb": "e5bde5c9cbb95082700011f0b7ef2c0a41900b0a9fd7434f6e90448e2a7b4e50",
    "nftables_1.0.9-1ubuntu0.1_amd64.deb": "d648859fccde3c17b8b9b89993427564f91f394a39306db1f67bd5ea3ac42c6e",
}
LOSS_POLICY = """
table inet rc5_loss {
  counter dropped {}
  chain input {
    type filter hook input priority filter; policy accept;
    ip saddr 192.0.2.2 ip daddr 198.51.100.2 tcp dport 8080 tcp flags & (syn | ack) == syn counter name dropped drop
  }
}
"""


def check(condition, description):
    if not condition:
        raise RuntimeError(description)


def report(event, **values):
    print(json.dumps({"event": event, **values}, sort_keys=True), flush=True)


def invoke(*command, data=None, allowed_failure=False):
    result = subprocess.run(command, input=data, capture_output=True, text=True, timeout=8)
    if not allowed_failure:
        check(result.returncode == 0, f"{' '.join(command)}: {result.stderr.strip()}")
    return result


def namespace_id(pid):
    return os.stat(f"/proc/{pid}/ns/net").st_ino


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)
    if process.stdout is not None:
        process.stdout.close()


def actor_command(namespace, uid, *args):
    return [
        *namespace, "setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups",
        "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs",
        *ACTOR, *map(str, args),
    ]


def launch(stack, namespace, uid, *args):
    process = subprocess.Popen(actor_command(namespace, uid, *args), stdout=subprocess.PIPE, text=True)
    stack.callback(stop, process)
    ready, _, _ = select.select([process.stdout], [], [], 4)
    check(ready and process.stdout.readline().strip() == "ready", f"{args[0]} failed to start")
    return process


def actor(namespace, uid, *args):
    return json.loads(invoke(*actor_command(namespace, uid, *args)).stdout)


def links(namespace=()):
    return [link["ifname"] for link in json.loads(invoke(*namespace, "ip", "-j", "link", "show").stdout)]


def wait_for_links(expected):
    # Linux removes veth peers asynchronously when the last namespace holder exits.
    deadline = time.monotonic() + 3
    current = links()
    while current != expected and time.monotonic() < deadline:
        time.sleep(0.02)
        current = links()
    check(current == expected, f"Namespace cleanup left unexpected links: {current}")


def nft_command(directory, packages):
    if packages is None:
        path = shutil.which("nft")
        check(path, "Provide installed nft or --nft-packages with the three pinned local archives")
        return [path]
    for name, expected in NFT_PACKAGES.items():
        package = packages / name
        with package.open("rb") as source:
            check(hashlib.file_digest(source, "sha256").hexdigest() == expected, f"Wrong SHA-256: {name}")
        invoke("dpkg-deb", "-x", str(package), str(directory))
    return [
        "env", f"LD_LIBRARY_PATH={directory / 'usr/lib/x86_64-linux-gnu'}:{directory / 'lib/x86_64-linux-gnu'}",
        str(directory / "usr/sbin/nft"),
    ]


def counter(namespace, nft, table, name):
    output = json.loads(invoke(*namespace, *nft, "-j", "list", "counter", "inet", table, name).stdout)
    return next(entry["counter"]["packets"] for entry in output["nftables"] if "counter" in entry)


def create_namespace(stack):
    keeper = subprocess.Popen(["unshare", "--net", "--", "/usr/bin/sleep", "120"])
    stack.callback(stop, keeper)
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline and keeper.poll() is None:
        instance = namespace_id(keeper.pid)
        if instance != namespace_id("self"):
            prefix = ("nsenter", "--target", str(keeper.pid), "--net", "--")
            check(links(prefix) == ["lo"], "New actor has unexpected links")
            return keeper, prefix, instance
        time.sleep(0.01)
    raise RuntimeError("Could not create an isolated actor namespace")


def address(namespace, device, cidr):
    options = ("-6",) if ":" in cidr else ("-4",)
    flags = ("nodad",) if options == ("-6",) else ()
    invoke(*namespace, "ip", *options, "addr", "add", cidr, "dev", device, *flags)


def connect(keeper, namespace, outside, inside, outside_addresses, inside_addresses):
    invoke("ip", "link", "add", outside, "type", "veth", "peer", "name", inside)
    invoke("ip", "link", "set", inside, "netns", str(keeper.pid))
    for cidr in outside_addresses:
        address((), outside, cidr)
    for cidr in inside_addresses:
        address(namespace, inside, cidr)
    invoke("ip", "link", "set", outside, "up")
    invoke(*namespace, "ip", "link", "set", inside, "up")


def route(namespace, network, router, device):
    version = "-6" if ":" in network else "-4"
    invoke(*namespace, "ip", version, "route", "add", network, "via", router, "dev", device)


def no_default(namespace):
    for version in ("-4", "-6"):
        check(not invoke(*namespace, "ip", version, "route", "show", "default").stdout, "Unexpected default route")


def check_privileges(namespace, uid):
    values = actor(namespace, uid, "privileges")
    check(values["uid"] == values["gid"] == uid and values["NoNewPrivs"] == "1", f"Unexpected privileges: {values}")
    check(all(int(value, 16) == 0 for field, value in values.items() if field.startswith("Cap")),
          f"Unexpected capabilities: {values}")
    return values


def create_gate(stack, nft):
    keeper, namespace, instance = create_namespace(stack)
    failed = invoke(*namespace, *nft, "-f", "-", data="table inet rc5_lab {", allowed_failure=True)
    check(failed.returncode and links(namespace) == ["lo"], "Invalid policy did not prevent configuration")
    no_default(namespace)
    invoke(*namespace, *nft, "-f", str(HERE / "gateway.nft"))
    counter(namespace, nft, "rc5_lab", "blocked_out")
    check(links(namespace) == ["lo"], "Gateway acquired a link before policy load")
    connect(keeper, namespace, "gwr", "gw0", ("192.0.2.1/30", "2001:db8:10::1/64"),
            ("192.0.2.2/30", "2001:db8:10::2/64"))
    route(namespace, "198.51.100.0/28", "192.0.2.1", "gw0")
    route(namespace, "2001:db8:20::/64", "2001:db8:10::1", "gw0")
    no_default(namespace)
    return namespace, instance


def check_blocks(gate, nft):
    for name in FIXTURES:
        check(actor((), FIXTURE_UID, "fixture-check", name)["result"] == "ok", f"{name} fixture is not listening")
    blocked = {}
    for name in sorted(FIXTURES.keys() - {"v4", "v6"}):
        label = name.replace("-", "_")
        initial = counter(gate, nft, "rc5_lab", label)
        blocked[name] = actor(gate, GATEWAY_UID, "fixture-check", name)
        current = counter(gate, nft, "rc5_lab", label)
        check(blocked[name]["result"] == "denied" and current > initial, f"{name} was not blocked by nftables")
        blocked[name]["dropped_packets"] = current - initial
    report("protected_fixtures", **blocked)


def check_retransmission(edge, fixture, nft, api):
    invoke(*fixture, *nft, "-f", "-", data=LOSS_POLICY)
    client = subprocess.Popen(actor_command(edge, EDGE_UID, "local", api, "v4"),
                              stdout=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 2
        dropped = 0
        try:
            while time.monotonic() < deadline and client.poll() is None:
                dropped = counter(fixture, nft, "rc5_loss", "dropped")
                if dropped:
                    break
                time.sleep(0.01)
        finally:
            invoke(*fixture, *nft, "delete", "table", "inet", "rc5_loss")
        result = json.loads(client.communicate(timeout=5)[0])
        check(client.returncode == 0 and dropped == 1 and result["result"] == "ok",
              f"Retransmission failed: {dropped=}, {result=}")
        report("tcp_retransmission", dropped_syn=dropped, result=result)
    finally:
        stop(client)


def check_mtu(edge, gate, nft, api):
    invoke("ip", "link", "set", "fxr", "mtu", "1280")
    try:
        for operation, count in (("v4", "pmtu4"), ("v6", "pmtu6")):
            before = counter(gate, nft, "rc5_lab", count)
            result = actor(edge, EDGE_UID, "local", api, operation)
            delta = counter(gate, nft, "rc5_lab", count) - before
            check(result == {"result": "ok", "path_mtu": 1280} and delta > 0,
                  f"{operation} PMTUD failed: {delta=}, {result=}")
            report("pmtud", protocol=operation, accepted_icmp=delta, result=result)
    finally:
        invoke("ip", "link", "set", "fxr", "mtu", "1500")


def run(stack, room, nft):
    fixture_keeper, fixture, _ = create_namespace(stack)
    _, backend, _ = create_namespace(stack)
    _, edge, _ = create_namespace(stack)
    for path, user, group in ((room / "api", BACKEND_UID, EDGE_UID), (room / "gate", GATEWAY_UID, BACKEND_UID)):
        path.mkdir()
        os.chown(path, user, group)
        path.chmod(0o2750)
    api, gateway_socket = room / "api/socket", room / "gate/socket"
    launch(stack, backend, BACKEND_UID, "backend", api, gateway_socket)
    for namespace, uid in ((backend, BACKEND_UID), (edge, EDGE_UID)):
        no_default(namespace)
        check(links(namespace) == ["lo"], f"Actor {uid} has direct network interface")
        direct = {}
        for name in ("v4", "v6"):
            reply = actor(namespace, uid, "fixture-check", name)
            check(reply["result"] == "denied" and reply["errno"] in
                  (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL), f"Direct connectivity: {reply}")
            direct[name] = errno.errorcode[reply["errno"]]
        report("networkless", links=links(namespace), direct=direct, privileges=check_privileges(namespace, uid))

    def check_availability(stage, expected_online):
        offline = actor(edge, EDGE_UID, "local", api, "offline")["result"]
        v4 = actor(edge, EDGE_UID, "local", api, "v4")["result"]
        check(offline == "offline-ok" and v4 == expected_online, f"Wrong availability at {stage}: {offline}, {v4}")
        report("availability", stage=stage, offline=offline, ipv4=v4)

    check_availability("before_gateway", "unavailable")
    for family in ("ipv4", "ipv6"):
        setting = "ip_forward" if family == "ipv4" else "conf.all.forwarding"
        invoke("sysctl", "-q", "-w", f"net.{family}.{setting}=1")
    connect(fixture_keeper, fixture, "fxr", "fx0", ("198.51.100.1/28", "2001:db8:20::1/64"),
            ("198.51.100.2/28", "198.51.100.3/32", "198.51.100.4/32", "198.51.100.5/32",
             "198.51.100.6/32", "2001:db8:20::2/64", "2001:db8:20::3/64"))
    route(fixture, "192.0.2.0/30", "198.51.100.1", "fx0")
    route(fixture, "2001:db8:10::/64", "2001:db8:20::1", "fx0")
    no_default(fixture)
    no_default(())
    launch(stack, fixture, FIXTURE_UID, "fixture")
    with ExitStack() as gateway_stack:
        gate, original = create_gate(gateway_stack, nft)
        report("gateway_privileges", **check_privileges(gate, GATEWAY_UID))
        process = launch(gateway_stack, gate, GATEWAY_UID, "gateway", gateway_socket)
        check_availability("first_start", "ok")
        ipv6 = actor(edge, EDGE_UID, "local", api, "v6")
        check(ipv6["result"] == "ok", "IPv6 fixture failed")
        for path, namespace, uid, operation in (
            (gateway_socket, edge, EDGE_UID, "v4"),
            (gateway_socket, backend, BACKEND_UID, "other"),
            (api, gate, GATEWAY_UID, "offline"),
        ):
            check(actor(namespace, uid, "local", path, operation)["result"] == "denied",
                  f"IPC unexpectedly accepted {uid=} {operation=}")
        check(json.loads(invoke(*ACTOR, "local", str(gateway_socket), "v4").stdout)["result"] == "denied",
              "Gateway accepted a peer with an unauthorized UID")
        report("ipc", ipv6=ipv6, wrong_uid="denied", invalid_operation="denied",
               edge_to_gateway="denied", gateway_to_backend="denied")
        check_blocks(gate, nft)
        check_retransmission(edge, fixture, nft, api)
        check_mtu(edge, gate, nft, api)
        stop(process)
        check_availability("gateway_stopped", "unavailable")
        gateway_socket.unlink()
        launch(gateway_stack, gate, GATEWAY_UID, "gateway", gateway_socket)
        check_availability("gateway_restarted", "ok")
    wait_for_links(["lo", "fxr"])
    check_availability("namespace_destroyed", "unavailable")
    gateway_socket.unlink()
    with ExitStack() as gateway_stack:
        gate, current = create_gate(gateway_stack, nft)
        check(original != current, "Gateway namespace was not recreated")
        launch(gateway_stack, gate, GATEWAY_UID, "gateway", gateway_socket)
        check_availability("namespace_recreated", "ok")
        check(actor(edge, EDGE_UID, "local", api, "v6")["result"] == "ok", "Recreated gateway lacks IPv6")
        check_blocks(gate, nft)
        report("policy_lifecycle", invalid_load="blocked_before_link", previous_link="removed",
               new_namespace=True, ipv6="ok")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nft-packages", type=Path, help="directory with the optional pinned Ubuntu archives")
    opts = parser.parse_args()
    check(os.geteuid() == 0, "The isolated namespace initializer requires root")
    check(namespace_id("self") != namespace_id(1), "Refusing to run in the initial network namespace")
    check(links() == ["lo"], "Refusing to run in a namespace with another network interface")
    no_default(())
    with ExitStack() as stack:
        room = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="rc5-egress-", dir="/tmp")))
        room.chmod(0o755)
        nft = nft_command(room / "nft", opts.nft_packages)
        report("environment", kernel=os.uname().release, python=sys.version.split()[0],
               nft=invoke(*nft, "--version").stdout.strip())
        run(stack, room, nft)
    wait_for_links(["lo"])
    report("completed", remaining_links=links())


if __name__ == "__main__":
    main()
