"""Exercise the candidate policy and TLS pinning on a Docker bridge without default routes."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import select
import subprocess
import tempfile

from docker_runtime import DOCKER, Trial, docker, report, tool_payload
from bridge_acceptance import host_ip
from run import check


SOURCE = Path(__file__).resolve().parents[2] / "app/gateway_network.py"
NAME = "rotating.example.org"
# Before executing any probe, remove both endpoints' default routes.
# These addresses then exist only as aliases on the fixture reachable by explicit routes.
ADDRESSES = ("93.184.216.34", "93.184.216.35", "93.184.216.36", "93.184.216.37")
FIXTURE = """
import http.server, itertools, json, pathlib, socket, ssl, struct, sys
from threading import Thread
cfg = json.load(sys.stdin)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
cert, key = pathlib.Path("/dev/shm/cert.pem"), pathlib.Path("/dev/shm/key.pem")
cert.write_text(cfg["certificate"])
key.write_text(cfg["key"])
context.load_cert_chain(cert, key)
cert.unlink()
key.unlink()

class Server(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        content = self.connection.getsockname()[0].encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

def serve_dns(listener):
    first, second = cfg["addresses"][:2]
    for values in itertools.chain(([first], [second], [first, cfg["private"]]), itertools.repeat([second])):
        query, peer = listener.recvfrom(512)
        head = query[:2] + struct.pack("!5H", 0x8180, 1, len(values), 0, 0)
        records = b"".join(bytes.fromhex("c00c00010001000000000004") + socket.inet_aton(ip) for ip in values)
        listener.sendto(head + query[12:] + records, peer)

with http.server.ThreadingHTTPServer(("0.0.0.0", 443), Server) as api, socket.socket(type=socket.SOCK_DGRAM) as dns:
    api.socket = context.wrap_socket(api.socket, server_side=True)
    dns.bind(("0.0.0.0", 53))
    Thread(target=serve_dns, args=(dns,), daemon=True).start()
    print("ready", flush=True)
    api.serve_forever()
"""
CONNECT = """
import asyncio, json, socket, ssl, struct, sys
import httpx
from app import network
config = json.load(sys.stdin)
dns = config["resolver"]
name = config["name"]
context = ssl.create_default_context(cadata=config["certificate"])
client = httpx.AsyncClient

def controlled_client(**options):
    assert options["trust_env"] is False
    return client(verify=context, **options)

async def resolver(host, port):
    assert (host, port) == (name, 443)
    qname = b"".join(bytes((len(label),)) + label.encode("ascii") for label in host.split("."))
    query = bytes.fromhex("aaf001000001000000000000") + qname + bytes.fromhex("0000010001")
    loop = asyncio.get_running_loop()
    with socket.socket(type=socket.SOCK_DGRAM) as stream:
        stream.connect((dns, 53))
        stream.setblocking(False)
        await loop.sock_sendall(stream, query)
        response = await asyncio.wait_for(loop.sock_recv(stream, 512), 2)
    count = struct.unpack("!H", response[6:8])[0]
    assert response[:2] == query[:2] and 0 < count <= 2 and len(response) == len(query) + 16 * count
    return [socket.inet_ntoa(response[len(query)+i*16+12:len(query)+i*16+16]) for i in range(count)]

async def run():
    network.resolve_addresses = resolver
    network.httpx.AsyncClient = controlled_client
    url = httpx.URL("https://" + name + "/")
    seen = []
    for target in config["addresses"][:2]:
        padding = {"X-Fixture-Padding": "a" * 5000} if config["routed"] else None
        async with network.public_response("GET", url, headers=padding) as response:
            assert response.status_code == 200 and (await response.aread()).decode() == target
            seen.append(target)
    try:
        await network.resolve_public(url)
    except network.PolicyError:
        pass
    else:
        raise RuntimeError("Mixed DNS answer escaped the full-answer validation")
    print(json.dumps({"dynamic_tls_destinations": len(set(seen)), "mixed_dns_blocked": True}))

asyncio.run(run())
"""
PROBE = """
import socket, sys
try:
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=0.5):
        print("false")
except TimeoutError:
    print("true")
"""


def rules(trial, target, text, table="linkguard_gateway", family="inet"):
    return trial.helper(target, f"""
run("nft", "-f", "-", data={text!r})
print(json.dumps(json.loads(run("nft", "-j", "list", "table", {family!r}, {table!r}).stdout)["nftables"]))
""", admin=True)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)


def start_fixture(trial, fixture, config):
    p = subprocess.Popen((*DOCKER, "exec", "-i", fixture, "python", "-I", "-B", "-c", FIXTURE),
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    trial.stack.callback(stop, p)
    with p.stdin as pipe:
        json.dump(config, pipe)
    readable, _, _ = select.select([p.stdout], [], [], 5)
    check(readable and p.stdout.readline().strip() == "ready", "HTTPS and DNS fixture unavailable")


def remove_default_routes(trial, holder):
    trial.helper(holder, """
for family in ("-4", "-6"):
    if run("ip", family, "route", "show", "default").stdout:
        run("ip", family, "route", "del", "default")
    assert not run("ip", family, "route", "show", "default").stdout
print("{}")
""", admin=True)


def route_between(trial, holder, fixture, bridge, downstream):
    router = trial.start("mtu-router", bridge, forwarding=True)
    docker("network", "connect", downstream, router)
    endpoints = json.loads(docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", router).stdout)
    check(set(endpoints) == {bridge, downstream}, "Unexpected router networks")
    front, back = (endpoints[name]["IPAddress"] for name in (bridge, downstream))
    fixture_ip, worker_ip = host_ip(fixture, downstream), host_ip(holder, bridge)
    remove_default_routes(trial, router)
    trial.helper(router, f"""
device = json.loads(run("ip", "-4", "-j", "route", "get", {fixture_ip!r}).stdout)[0]["dev"]
run("ip", "link", "set", device, "mtu", "1280")
for address in {ADDRESSES!r}:
    run("ip", "-4", "route", "add", address + "/32", "via", {fixture_ip!r}, "dev", device)
print("{{}}")
""", admin=True)
    trial.helper(fixture, f"""
run("ip", "-4", "route", "add", {worker_ip + '/32'!r}, "via", {back!r})
print("{{}}")
""", admin=True)
    trial.helper(holder, f"""
run("ip", "-4", "route", "add", {fixture_ip + '/32'!r}, "via", {front!r})
print("{{}}")
""", admin=True)
    return front


def run(trial, room, image, routed):
    bridge = f"{trial.prefix}-isolated"
    docker("network", "create", "--driver", "bridge", bridge)
    trial.stack.callback(docker, "network", "rm", bridge)
    downstream = bridge
    if routed:
        downstream = f"{bridge}-mtu"
        docker("network", "create", "--driver", "bridge", downstream)
        trial.stack.callback(docker, "network", "rm", downstream)
    fixture = trial.start("dns-tls", downstream)
    holder = trial.start("worker", bridge, image=image)
    for actor in (fixture, holder):
        remove_default_routes(trial, actor)
    fixture_ip = host_ip(fixture, downstream)
    worker_ip = host_ip(holder, bridge)
    gateway = route_between(trial, holder, fixture, bridge, downstream) if routed else fixture_ip
    trial.helper(fixture, f"""
for address in {ADDRESSES!r}:
    run("ip", "addr", "add", address + "/32", "dev", "eth0")
print("{{}}")
""", admin=True)
    trial.helper(holder, f"""
assert not run("ip", "-4", "route", "show", "default").stdout
for address in {ADDRESSES!r}:
    run("ip", "-4", "route", "add", address + "/32", "via", {gateway!r}, "dev", "eth0")
print("{{}}")
""", admin=True)
    cert, key = room / "cert", room / "key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
                    f"/CN={NAME}", "-addext", f"subjectAltName=DNS:{NAME}", "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True, timeout=8)
    start_fixture(trial, fixture, {"certificate": cert.read_text(), "key": key.read_text(),
                                   "addresses": ADDRESSES, "private": fixture_ip})
    positive = "import socket,sys; socket.create_connection((sys.argv[1],443),timeout=1).close()"
    docker("exec", holder, "python", "-B", "-c", positive, fixture_ip)
    namespace = {}
    exec(SOURCE.read_text(encoding="utf-8"), namespace)
    installed = rules(trial, holder, namespace["policy"](fixture_ip, (f"{ADDRESSES[2]}/32",)))
    check(sum(item.get("chain", {}).get("policy") == "drop" for item in installed) == 3, "Incomplete policy")
    loss = f"""
table inet rc5_loss {{
  set seen {{ type ipv4_addr; flags dynamic,timeout; timeout 10s; }}
  counter first_syn {{}}
  chain input {{
    type filter hook input priority filter; policy accept;
    ip saddr {worker_ip} ip daddr {ADDRESSES[0]} tcp dport 443 tcp flags & (syn | ack) == syn ip saddr != @seen add @seen {{ ip saddr }} counter name first_syn drop
  }}
}}
"""
    rules(trial, fixture, loss, "rc5_loss")
    results = docker("exec", "-i", holder, "python", "-B", "-c", CONNECT, source=json.dumps({
        "resolver": fixture_ip, "name": NAME, "certificate": cert.read_text(), "addresses": ADDRESSES, "routed": routed,
    }), allowed_failure=True)
    if results.returncode:
        counts = trial.helper(fixture, """
data = json.loads(run("nft", "-j", "list", "counter", "inet", "rc5_loss", "first_syn").stdout)["nftables"]
print(json.dumps(next(row["counter"]["packets"] for row in data if "counter" in row)))
""", admin=True)
        raise RuntimeError(f"TLS fixture failed with {counts} discarded SYN: {results.stderr.splitlines()[-1]}")
    report("rotation", **json.loads(results.stdout))
    packets = trial.helper(fixture, """
data = json.loads(run("nft", "-j", "list", "counter", "inet", "rc5_loss", "first_syn").stdout)["nftables"]
print(json.dumps(next(row["counter"]["packets"] for row in data if "counter" in row)))
""", admin=True)
    check(packets == 1, f"Unexpected retransmission count: {packets}")
    if routed:
        pmtud = trial.helper(holder, """
data = json.loads(run("nft", "-j", "list", "counter", "inet", "linkguard_gateway", "pmtud").stdout)["nftables"]
print(json.dumps(next(row["counter"]["packets"] for row in data if "counter" in row)))
""", admin=True)
        check(pmtud > 0, "The candidate did not receive related PMTU ICMP")
        report("pmtud", route_mtu=1280, related_icmp=pmtud)
    rules(trial, holder, f"""
table ip scoped_translation {{
  chain output {{
    type nat hook output priority dstnat;
    ip daddr {ADDRESSES[3]} tcp dport 443 dnat to {fixture_ip}
  }}
}}
""", "scoped_translation", "ip")
    for address in (fixture_ip, *ADDRESSES[2:]):
        check(json.loads(docker("exec", holder, "python", "-B", "-c", PROBE, address, "443").stdout),
              "Protected or translated endpoint was reachable")
    report("egress_policy", protected_private=True, protected_public_overlay=True, protected_after_local_dnat=True,
           first_syn_lost=packets, outbound_http_to_real_hosts=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nft-packages", type=Path, required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--routed", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="rc5-dynamic-") as directory, ExitStack() as stack:
        room = Path(directory)
        run(Trial(stack, tool_payload(room, args.nft_packages)), room, args.image, args.routed)
    report("completed", cleaned=True)


if __name__ == "__main__":
    main()
