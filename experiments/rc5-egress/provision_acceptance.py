"""Exercise the production provisioner with an isolated Docker uplink and local fixtures."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import secrets
import select
import subprocess
import sys
import tempfile

from dynamic_policy import ADDRESSES, NAME, PROBE, FIXTURE
from docker_candidate import CHECK
from run import check, report

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from deploy import gateway_provision as provision


# libc asks for both record types. Return an empty AAAA answer without advancing the A sequence.
DNS_FIXTURE = FIXTURE.replace(
    'dns.bind(("0.0.0.0", 53))', 'dns.bind((cfg["resolver"], 53))',
).replace(
    'for values in itertools.chain(([first], [second], [first, cfg["private"]]), itertools.repeat([second])):',
    '''answers = itertools.chain(([first], [second], [first, cfg["private"]]), itertools.repeat([second]))
    while True:''',
).replace(
    'head = query[:2]',
    'values = next(answers) if query[-4:-2] == bytes.fromhex("0001") else []\n        head = query[:2]',
).replace(
    'content = self.connection.getsockname()[0].encode()',
    'content = (self.connection.getsockname()[0] + " " + self.client_address[0]).encode()',
).replace(
    'class Server(http.server.BaseHTTPRequestHandler):',
    'class Server(http.server.BaseHTTPRequestHandler):\n    protocol_version = "HTTP/1.1"',
)

TLS = """
import asyncio, json, ssl, sys
import httpx
from app import network
cfg = json.load(sys.stdin)
context = ssl.create_default_context(cadata=cfg["certificate"])
client = httpx.AsyncClient
network.httpx.AsyncClient = lambda **kwargs: client(verify=context, **kwargs)
async def accept():
    seen = []
    url = httpx.URL("https://" + cfg["name"])
    for ip in cfg["addresses"][:2]:
        network.DNS_CACHE.clear()
        async with network.public_response("GET", url) as response:
            assert response.status_code == 200
            actual, peer = (await response.aread()).decode().split()
            assert (actual, peer) == (ip, cfg["router"]), (actual, peer)
            seen.append(actual)
    network.DNS_CACHE.clear()
    try:
        await network.resolve_public(url)
    except network.PolicyError:
        pass
    else:
        raise AssertionError("DNS mixed answer accepted")
    print(json.dumps({"destination_count": len(set(seen)), "snat_seen_by_peer": True, "mixed_dns_blocked": True}))
asyncio.run(accept())
"""
PERSISTENT = """
import http.client, json, socket, ssl, sys
cfg = json.loads(sys.stdin.readline())
context = ssl.create_default_context(cadata=cfg["certificate"])
request = ("GET / HTTP/1.1\\r\\nHost: " + cfg["name"] + "\\r\\n\\r\\n").encode()
with socket.create_connection((cfg["ip"], 443), timeout=1) as raw, context.wrap_socket(raw, server_hostname=cfg["name"]) as stream:
    stream.sendall(request)
    response = http.client.HTTPResponse(stream)
    response.begin()
    assert response.status == 200 and response.read().decode().split()[0] == cfg["ip"]
    print("completed", flush=True)
    sys.stdin.readline()
    stream.sendall(request)
    try:
        stream.recv(1)
    except TimeoutError:
        print("revoked", flush=True)
    else:
        raise RuntimeError("Established flow was not cut")
"""
TCP_DNS = """
import socket, sys
# A DNS-over-TCP fixture which uses a known locally scoped response.
with socket.create_connection((sys.argv[1], 53), timeout=1) as stream:
    stream.sendall(b"DNS")
    assert stream.recv(3) == b"DNS"
"""


def certificate(room, cert, key, name):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
                    f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}", "-keyout", str(key), "-out", str(cert)],
                   check=True, cwd=room, capture_output=True, timeout=8)


def bridge_ip(name, bridge):
    endpoints = provision.command("inspect", "--format", "{{json .NetworkSettings.Networks}}", name).stdout
    return json.loads(endpoints)[bridge]["IPAddress"]


def counters(install, namespace, table, name):
    return int(install.helper(namespace, f"""
data = json.loads(run('nft', '-j', 'list', 'counter', 'inet', {table!r}, {name!r}))['nftables']
print(next(item['counter']['packets'] for item in data if 'counter' in item))
"""))


def private_config(room):
    config = room / "config"
    config.mkdir(mode=0o700)
    origin = "https://consent.example.org"
    token = secrets.token_urlsafe(40)
    certificate(room, config / "cert.pem", config / "key.pem", "consent.example.org")
    (config / "authority.env").write_text(
        "LINKGUARD_MODE=shared\nLINKGUARD_BIND=127.0.0.1\nLINKGUARD_TRUSTED_PROXY=127.0.0.1\n"
        f"LINKGUARD_SHARED_ORIGIN={origin}\nLINKGUARD_EXTERNAL_TOKEN={token}\n"
        f"LINKGUARD_ANALYSIS_TOKEN={secrets.token_urlsafe(40)}\nLINKGUARD_OFFLINE=false\n", encoding="ascii")
    for path in config.iterdir():
        path.chmod(0o600)
    return config, origin, token


def accept(args, room, cleanup):
    config, origin, token = private_config(room)
    # The resolver alias belongs exclusively to the disposable fixture. No uplink has a default route.
    resolver = "198.18.0.53"
    install = provision.Installation(cleanup, room, args.image, args.nft_packages, resolver, [f"{ADDRESSES[2]}/32"])
    install.workloads(config)
    bridge = install.uplink()
    install.start_perimeter(bridge)
    health = provision.command("inspect", "--format", "{{json .Config.Healthcheck.Test}}", install.router)
    check(json.loads(health.stdout) == ["NONE"], "Perimeter inherited the backend socket health check")
    fixture = install.project + "-fixture"
    provision.command("run", "-d", "--rm", *provision.SAFE, "--name", fixture, "--network", bridge,
                      install.image, "-IB", "-c", "import time; time.sleep(180)")
    cleanup.callback(provision.command, "container", "rm", "-f", fixture)
    fixture_ip, router_ip = (bridge_ip(name, bridge) for name in (fixture, install.router))
    install.helper(fixture, f"""
if run('ip', '-4', 'route', 'show', 'default').strip():
    run('ip', '-4', 'route', 'del', 'default')
assert not run('ip', '-4', 'route', 'show', 'default').strip()
for address in {(*ADDRESSES[:3], resolver)!r}:
    run('ip', '-4', 'addr', 'add', address + '/32', 'dev', 'eth0')
""")
    install.helper(install.router, f"""
if run('ip', '-4', 'route', 'show', 'default').strip():
    run('ip', '-4', 'route', 'del', 'default')
assert not run('ip', '-4', 'route', 'show', 'default').strip()
for address in {(*ADDRESSES, resolver)!r}:
    run('ip', '-4', 'route', 'add', address + '/32', 'via', {fixture_ip!r}, 'dev', 'eth0')
""")
    cert, key = room / "fixture-cert", room / "fixture-key"
    certificate(room, cert, key, NAME)
    # Run simultaneous TCP/UDP DNS so the policy is exercised for both transports.
    source = DNS_FIXTURE.replace('print("ready", flush=True)', '''
    def tcp_dns():
        with socket.create_server((cfg["resolver"], 53)) as listener:
            while True:
                peer, _ = listener.accept()
                with peer:
                    peer.sendall(peer.recv(3))
    Thread(target=tcp_dns, daemon=True).start()
    print("ready", flush=True)''')
    process = subprocess.Popen((*provision.DOCKER, "exec", "-i", fixture, "python", "-IB", "-c", source),
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    cleanup.callback(process.wait, 5)
    cleanup.callback(process.terminate)
    with process.stdin as stream:
        json.dump({"certificate": cert.read_text(), "key": key.read_text(), "addresses": ADDRESSES,
                   "private": fixture_ip, "resolver": resolver}, stream)
    check(select.select([process.stdout], [], [], 5)[0] and process.stdout.readline().strip() == "ready",
          "Fixture did not start")
    records = {role: install.prepare_worker(role) for role in provision.LINKS}
    nav = install.roles["navigation"]

    def blocked(ip):
        return json.loads(provision.command("exec", nav, "python", "-IB", "-c", PROBE, ip, "443").stdout)

    check(blocked(ADDRESSES[0]), "Traffic opened before activation")
    install.activate(records)
    for role, record in records.items():
        code = f"from app.gateway_network import ready; assert ready({role!r}, {record['generation']!r})"
        provision.command("exec", install.roles[role], "python", "-B", "-c", code)
    browser = provision.command("run", "--rm", "-i", *provision.SAFE, "--network=none", "--user=21004:21004",
                                "--mount", install.mount("authority-socket", "/consent") + ",readonly",
                                install.image, "-B", "-c", CHECK, source=json.dumps({
                                    "token": token, "origin": origin, "certificate": (config / "cert.pem").read_text(),
                                }))
    report("browser_contract", **json.loads(browser.stdout))
    provision.command("exec", nav, "python", "-IB", "-c", TCP_DNS, resolver)
    tls = provision.command("exec", "-i", nav, "python", "-B", "-c", TLS, source=json.dumps({
        "name": NAME, "certificate": cert.read_text(), "router": router_ip, "addresses": ADDRESSES,
    }))
    report("dns_tls", **json.loads(tls.stdout))
    # DNAT occurs in the perimeter, after the packet has left the worker namespace.
    install.apply(f"""
table ip fixture_dnat {{
  chain inbound {{
    type nat hook prerouting priority dstnat; policy accept;
    ip daddr {ADDRESSES[3]} tcp dport 443 dnat to {fixture_ip}
  }}
}}
""")
    denied = counters(install, install.router, "linkguard_perimeter", "denied")
    check(blocked(ADDRESSES[3]), "The translated protected destination was reachable")
    check(counters(install, install.router, "linkguard_perimeter", "denied") > denied, "Missing post-DNAT drop")
    check(blocked(ADDRESSES[2]) and blocked(fixture_ip), "Protected address reached")
    check(counters(install, install.router, "linkguard_perimeter", "translated") > 0, "Missing SNAT accounting")

    connection = subprocess.Popen((*provision.DOCKER, "exec", "-i", nav, "python", "-IB", "-c", PERSISTENT),
                                  text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    cleanup.callback(connection.wait, 5)
    cleanup.callback(connection.terminate)
    connection.stdin.write(json.dumps({"ip": ADDRESSES[1], "name": NAME, "certificate": cert.read_text()}) + "\n")
    connection.stdin.flush()
    check(select.select([connection.stdout], [], [], 5)[0] and connection.stdout.readline().strip() == "completed",
          "No established HTTPS exchange to revoke")
    install.revoke()
    with connection.stdin as stream:
        stream.write("check\n")
    check(connection.wait(timeout=5) == 0 and connection.stdout.read().strip() == "revoked",
          "Established flow survived revocation")
    check(blocked(ADDRESSES[1]), "A new flow opened after revocation")
    provision.command("exec", nav, "python", "-B", "-c",
                      "from app.gateway_network import ready; assert not ready('navigation')")
    report("perimeter", tcp_dns=True, fail_closed_start=True, protected_post_dnat=True,
           live_flow_revoked=True, new_flow_revoked=True, external_requests=0)


def recovery(args, room, cleanup):
    config, _, _ = private_config(room)
    process = subprocess.Popen((sys.executable, "-B", str(provision.ROOT / "deploy/gateway_provision.py"),
                                "--image", args.image, "--config", str(config), "--nft-packages",
                                str(args.nft_packages), "--resolver", "192.0.2.99", "--protect", "0.0.0.0/0"),
                               stdout=subprocess.PIPE, text=True)

    def stop():
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=45)
        process.stdout.close()

    def project_ready():
        check(select.select([process.stdout], [], [], 45)[0], "Supervisor did not finish provisioning")
        ready = process.stdout.readline().split()
        check(len(ready) > 2 and ready[0].startswith("linkguard-gw-") and ready[1] == "ready",
              "Supervisor did not report readiness")
        return ready[0]

    def workers(project):
        return provision.command("ps", "-q", "--filter", f"label=com.docker.compose.project={project}",
                                 "--filter", "label=com.docker.compose.service=navigation").stdout.split()

    cleanup.callback(stop)
    first = project_ready()
    [worker] = workers(first)
    provision.command("kill", worker)
    second = project_ready()
    check(second != first and not workers(first) and len(workers(second)) == 1, "Supervisor did not replace the project")
    stop()
    check(process.returncode == 0 and not workers(second), "Supervisor did not clean up after SIGTERM")
    for project in (first, second):
        check(not provision.command("network", "ls", "-q", "--filter", f"name=^{project}-uplink$").stdout.strip(),
              "Disposable uplink survived cleanup")
    report("supervisor", restarted_automatically=True, cleaned_on_sigterm=True, external_requests=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--nft-packages", required=True, type=Path)
    parser.add_argument("--recovery", action="store_true")
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="rc5-provision-") as directory, ExitStack() as cleanup:
            (recovery if args.recovery else accept)(args, Path(directory), cleanup)
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.stderr) from None
    report("completed", cleaned=True)


if __name__ == "__main__":
    main()
