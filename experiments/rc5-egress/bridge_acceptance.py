"""Exercise an isolated Docker-managed bridge and namespace-local revocation."""

import argparse
from contextlib import ExitStack
import ipaddress
import json
from pathlib import Path
import select
import subprocess
import tempfile

from docker_runtime import DOCKER, TCP, Trial, docker, report, tool_payload
from run import check


RESPONDER = """
import socketserver

class Fixture(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        try:
            while self.rfile.read(12288) == b"x" * 12288:
                self.request.sendall(b"fixture")
        except OSError:
            pass

with socketserver.ThreadingTCPServer(("0.0.0.0", 8080), Fixture) as server:
    server.daemon_threads = True
    server.serve_forever()
"""


def apply_policy(trial, holder, policy):
    return trial.helper(holder, f"""
run("nft", "-f", "-", data={policy!r})
print(json.dumps(json.loads(run("nft", "-j", "list", "table", "inet", "rc5_bridge").stdout)["nftables"]))
""", admin=True)


def ingress_policy():
    return """
table inet rc5_bridge {
  chain input {
    type filter hook input priority filter; policy drop;
    iifname "eth0" ip protocol tcp tcp dport 8443 ct state { new, established } accept
  }
  chain output {
    type filter hook output priority filter; policy drop;
    oifname "eth0" ip protocol tcp tcp sport 8443 ct direction reply ct state established accept
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
  }
}
"""


def egress_policy(fixture, port=8080):
    if isinstance(fixture, str):
        fixture = (fixture,)
    addresses = ", ".join(str(ipaddress.IPv4Address(address)) for address in fixture)
    check(addresses and type(port) is int and 1 <= port <= 65535, "Invalid destination set or port")
    return f"""
table inet rc5_bridge {{
  set fixtures {{ type ipv4_addr; elements = {{ {addresses} }}; }}
  counter denied {{}}
  chain input {{
    type filter hook input priority filter; policy drop;
    iifname "eth0" ip saddr @fixtures tcp sport {port} ct direction reply ct state established accept
  }}
  chain output {{
    type filter hook output priority filter; policy drop;
    oifname "eth0" ip daddr @fixtures tcp dport {port} ct direction original ct state {{ new, established }} accept
    counter name denied drop
  }}
  chain forward {{
    type filter hook forward priority filter; policy drop;
  }}
}}
"""


def host_ip(container, bridge):
    record = json.loads(docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", container).stdout)
    check(set(record) == {bridge}, "Unexpected network attachment")
    return str(ipaddress.IPv4Address(record[bridge]["IPAddress"]))


def connect(container, address, *options):
    return json.loads(docker("exec", container, "python", "-I", "-B", "-c", TCP, address, *options).stdout)


def run_trial(trial):
    bridge = f"{trial.prefix}-bridge"
    docker("network", "create", "--internal", "--driver", "bridge", bridge)
    trial.stack.callback(docker, "network", "rm", bridge)
    fixture = trial.start("fixture", bridge, RESPONDER)
    protected = trial.start("protected", bridge, RESPONDER)
    address, denied = host_ip(fixture, bridge), host_ip(protected, bridge)
    holder = trial.start("detentor", bridge)
    baseline = trial.describe(holder)
    check(set(baseline["links"]) == {"eth0", "lo"} and not any(baseline["caps"].values()), "Unsafe lab owner")
    check(connect(fixture, denied)["connected"], "Protected fixture failed its positive control")
    rules = apply_policy(trial, holder, egress_policy(address))
    chains = [item["chain"] for item in rules if "chain" in item]
    check(len(chains) == 3 and all(c["policy"] == "drop" for c in chains), "Incomplete policy")
    check(connect(holder, address)["connected"] and not connect(holder, denied)["connected"], "Fixture policy failed")
    inspected = trial.helper(holder, """
routes = run("ip", "-j", "route", "show", "default")
rules = json.loads(run("nft", "-j", "list", "table", "inet", "rc5_bridge").stdout)["nftables"]
count = next(row["counter"]["packets"] for row in rules if "counter" in row)
print(json.dumps({"default_routes": json.loads(routes.stdout), "denied": count}))
""", admin=True)
    check(not inspected["default_routes"] and inspected["denied"] > 0, "Unexpected route or counter")
    report("effective_docker_bridge", policy_before_workload=True, protected_fixture="blocked",
           external_default_route=False, v6_allowed=False, nft_dropped=inspected["denied"])

    invocation = (*DOCKER, "exec", "-i", holder, "python", "-I", "-B", "-c", TCP, address, "active")
    with subprocess.Popen(invocation, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
        read, _, _ = select.select([process.stdout], [], [], 6)
        check(read and json.loads(process.stdout.readline())["connected"], "Active socket did not establish")
        trial.helper(holder, """
run("nft", "flush", "set", "inet", "rc5_bridge", "fixtures")
print("{}")
""", admin=True)
        process.stdin.write("again\n")
        process.stdin.flush()
        read, _, _ = select.select([process.stdout], [], [], 7)
        check(read and not json.loads(process.stdout.readline())["connected"], "Established flow survived revocation")
        process.wait(timeout=4)
    check(connect(protected, address)["connected"] and not connect(holder, address)["connected"],
          "Revocation did not block new connections or positive control failed")
    report("namespace_revocation", established_denied=True, new_denied=True, fixture_available=True)


def desktop_probe(trial, cert, port):
    """Visit our own published health fixture through Docker Desktop's host alias."""
    bridge = f"{trial.prefix}-desktop"
    docker("network", "create", "--driver", "bridge", bridge)
    trial.stack.callback(docker, "network", "rm", bridge)
    holder = trial.start("probe", bridge)
    resolver = "import socket; print(socket.gethostbyname('host.docker.internal'))"
    alias = ipaddress.IPv4Address(docker("exec", holder, "python", "-I", "-B", "-c", resolver).stdout.strip())
    check(alias.is_private and not alias.is_loopback and not alias.is_link_local, "Unexpected Desktop host alias")
    rules = apply_policy(trial, holder, egress_policy(alias, port))
    check(sum(item.get("chain", {}).get("policy") == "drop" for item in rules) == 3, "Incomplete probe policy")
    program = f"""
from contextlib import closing
import http.client, json, socket, ssl, sys
ctx = ssl.create_default_context(cadata={cert!r})
class Pinned(http.client.HTTPSConnection):
    def connect(self):
        peer = socket.create_connection(({str(alias)!r}, {port}), self.timeout)
        self.sock = ctx.wrap_socket(peer, server_hostname="127.0.0.1")
with closing(Pinned("127.0.0.1", {port}, timeout=2)) as client:
    client.request("GET", "/health")
    reply = client.getresponse()
    assert reply.status == 200 and json.loads(reply.read(1024)) == {{"status": "ok"}}
    live = client.sock
    assert live is not None
    print("connected", flush=True)
    if sys.stdin.readline().strip() != "check":
        raise SystemExit("Missing revocation check")
    try:
        client.request("GET", "/health")
        assert client.sock is live
        reply = client.getresponse()
        reply.read(1024)
    except (OSError, http.client.HTTPException):
        print("revoked", flush=True)
    else:
        raise SystemExit("Established Desktop flow survived")
"""
    with subprocess.Popen((*DOCKER, "exec", "-i", holder, "python", "-I", "-B", "-c", program),
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
        read, _, _ = select.select([process.stdout], [], [], 7)
        check(read and process.stdout.readline().strip() == "connected", "Desktop loopback fixture was not reached")
        trial.helper(holder, 'run("nft", "flush", "set", "inet", "rc5_bridge", "fixtures")\nprint("{}")',
                     admin=True)
        process.stdin.write("check\n")
        process.stdin.flush()
        read, _, _ = select.select([process.stdout], [], [], 7)
        check(read and process.stdout.readline().strip() == "revoked" and process.wait(timeout=4) == 0,
              "Desktop flow revocation failed")
    report("desktop_outbound_probe", loopback_fixture="reached", host_alias_used=True, tls_verified=True,
           established_flow_revoked=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nft-packages", type=Path, required=True)
    parser.add_argument("--desktop-loopback-cert", type=Path)
    parser.add_argument("--port", type=int)
    args = parser.parse_args()
    if args.desktop_loopback_cert and not (args.port and 1024 <= args.port <= 65535):
        parser.error("The Desktop probe requires the port of the local preview.")
    with tempfile.TemporaryDirectory(prefix="rc5-bridge-") as work, ExitStack() as stack:
        trial = Trial(stack, tool_payload(Path(work), args.nft_packages))
        if args.desktop_loopback_cert:
            desktop_probe(trial, args.desktop_loopback_cert.read_text(encoding="ascii"), args.port)
        else:
            run_trial(trial)
    report("bridge_cleanup", completed=True)


if __name__ == "__main__":
    main()
