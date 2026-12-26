"""Packet-level, disposable, lab-only verification. Invoke under unshare --net."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time


def echo_tcp(conn):
    with conn:
        while data := conn.recv(32):
            conn.sendall(data)


def listen(port, udp, address="0.0.0.0"):
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((address, port))
    if udp:
        def loop():
            while True:
                data, sender = server.recvfrom(32)
                server.sendto(data, sender)
    else:
        server.listen()
        def loop():
            while True:
                conn, _ = server.accept()
                threading.Thread(target=echo_tcp, args=(conn,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return server


def peer():
    listeners = []
    streams = {}
    print("ready", flush=True)
    for line in sys.stdin:
        op, *args = json.loads(line)
        try:
            if op == "listen":
                listeners.append(listen(*args))
            if op == "connect":
                name, destination, port = args
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(0.6)
                    sock.connect((destination, port))
                    streams[name] = sock.dup()
                    streams[name].settimeout(0.6)
            if op == "exchange":
                streams[args[0]].sendall(b"test")
                assert streams[args[0]].recv(32) == b"test"
            if op == "udp":
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(0.6)
                    sock.sendto(b"test", tuple(args))
                    assert sock.recv(32) == b"test"
            print("ok", flush=True)
        except OSError as error:
            print(type(error).__name__, flush=True)


def ip(*args, pid=None):
    prefix = ["nsenter", f"--net=/proc/{pid}/ns/net", "--"] if pid else []
    return subprocess.check_output([*prefix, "ip", *map(str, args)], text=True)


def check(name, condition):
    print(f"{'PASS' if condition else 'FAIL'} {name}", flush=True)
    assert condition, name


def main():
    sys.path.insert(0, sys.argv[1])
    from deploy import egress
    assert set(link["ifname"] for link in json.loads(ip("-j", "link", "show"))) == {"lo"}
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
    ip("link", "set", "lo", "up")
    policy = egress.Policy.parse({
        "backend_bridge": "lg5-back0", "edge_bridge": "lg5-edge0", "uplink": "lg5-wan0",
        "backend_ipv4": "172.28.250.2", "edge_ipv4": "172.28.251.2", "resolver_ipv4": "11.0.0.3",
        "protected_ipv4": ["11.0.0.4/32"],
    })

    def create_peer(veth, address, bridge, gateway):
        process = subprocess.Popen(["unshare", "--net", "--", sys.executable, __file__, "--peer"],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        processes.append(process)
        assert process.stdout.readline() == "ready\n"
        ip("link", "add", veth, "type", "veth", "peer", "name", "lg-peer0")
        if bridge:
            ip("link", "set", veth, "master", bridge)
        ip("link", "set", "lg-peer0", "netns", process.pid)
        ip("link", "set", veth, "up")
        ip("link", "set", "lg-peer0", "name", "eth0", pid=process.pid)
        ip("addr", "add", address, "dev", "eth0", pid=process.pid)
        ip("link", "set", "eth0", "up", pid=process.pid)
        ip("link", "set", "lo", "up", pid=process.pid)
        ip("route", "add", "default", "via", gateway, pid=process.pid)
        return process

    def request(process, *command):
        process.stdin.write(json.dumps(command) + "\n")
        process.stdin.flush()
        answer = process.stdout.readline().strip()
        assert answer, command
        return answer

    def host_connect(address, port, exchange=True):
        try:
            with socket.create_connection((address, port), timeout=0.55) as conn:
                if exchange:
                    conn.sendall(b"test")
                    return conn.recv(32) == b"test"
                return True
        except OSError:
            return False

    def arm():
        for process in (backend, edge):
            egress.nft(egress.namespace_lease("add"), pid=process.pid)
        egress.nft(policy.lease_command("add"))

    def renew():
        for process in (backend, edge):
            egress.nft(egress.namespace_lease("delete") + egress.namespace_lease("add"), pid=process.pid)
        egress.nft(policy.lease_command("delete") + policy.lease_command("add"))

    processes = []
    try:
        for bridge, address in ((policy.backend_bridge, "172.28.250.1/24"),
                                (policy.edge_bridge, "172.28.251.1/24")):
            ip("link", "add", bridge, "type", "bridge")
            ip("addr", "add", address, "dev", bridge)
            ip("link", "set", bridge, "up")
        backend = create_peer("lg-back-v", "172.28.250.2/24", policy.backend_bridge, "172.28.250.1")
        edge = create_peer("lg-edge-v", "172.28.251.2/24", policy.edge_bridge, "172.28.251.1")
        wan_interface = "lg5-wan0"
        wan = create_peer(wan_interface, "11.0.0.2/24", None, "11.0.0.1")
        ip("addr", "add", "11.0.0.1/24", "dev", wan_interface)
        ip("addr", "add", "11.0.0.3/24", "dev", "eth0", pid=wan.pid)
        ip("addr", "add", "11.0.0.4/24", "dev", "eth0", pid=wan.pid)
        assert request(wan, "listen", 443, False) == "ok"
        assert request(wan, "listen", 53, False) == "ok"
        assert request(wan, "listen", 53, True, "11.0.0.3") == "ok"
        assert request(wan, "listen", 53, True, "11.0.0.2") == "ok"
        assert request(wan, "listen", 80, False) == "ok"
        assert request(edge, "listen", 8080, False) == "ok"
        assert request(backend, "listen", 53, True, "127.0.0.11") == "ok"
        host_fixture = listen(443, False, "172.28.250.1")

        try:
            egress.nft(policy.host_rules(15971921))
        except RuntimeError as error:
            if "Operation not supported" not in str(error):
                raise
            check("complete install is atomic when bridge family unavailable", egress.nft()[2] == set())
            print(f"BLOCKED complete bridge policy: {str(error).splitlines()[0]}", flush=True)
            if "--require-bridge" in sys.argv[2:]:
                raise SystemExit(1)
            egress.nft(policy.inet_rules(15971921))
        else:
            check("full host tables present", egress.nft()[2] == {"inet", "bridge"})
        for process in (backend, edge):
            egress.nft(egress.namespace_rules(), pid=process.pid)
        bindings = [egress.endpoint(backend.pid, policy.backend_ipv4), egress.endpoint(edge.pid, policy.edge_ipv4)]
        check("live endpoint identity and topology", len(egress.topology(policy, bindings)) == 3)

        check("initial backend denied", request(backend, "connect", "early", "11.0.0.2", 443) != "ok")
        check("initial edge denied", not host_connect(policy.edge_ipv4, 8080))
        closed_shape = egress.nft()[0]
        arm()
        check("live kernel lease decoded", egress.lease_valid({policy.backend_bridge, policy.edge_bridge}, egress.nft()[1], True))
        check("lease does not change static fingerprint", egress.nft()[0] == closed_shape)
        check("backend TCP 443 and existing data", request(backend, "connect", "held", "11.0.0.2", 443) == "ok"
              and request(backend, "exchange", "held") == "ok")
        check("host HTTP access to edge", host_connect(policy.edge_ipv4, 8080))
        check("edge loopback health path", request(edge, "connect", "health", "127.0.0.1", 8080) == "ok")
        check("direct permitted resolver UDP and TCP", request(backend, "udp", "11.0.0.3", 53) == "ok"
              and request(backend, "connect", "dnstcp", "11.0.0.3", 53) == "ok")
        renew()
        check("DNS at another address denied", request(backend, "udp", "11.0.0.2", 53) != "ok")
        check("DNS embedded loopback denied", request(backend, "udp", "127.0.0.11", 53) != "ok")
        check("protected public prefix and HTTP denied", request(backend, "connect", "protected", "11.0.0.4", 443) != "ok"
              and request(backend, "connect", "plain", "11.0.0.2", 80) != "ok")
        check("edge may not initiate WAN access", request(edge, "connect", "external", "11.0.0.2", 443) != "ok")
        renew()
        check("backend cannot access host or edge directly", request(backend, "connect", "host", "172.28.250.1", 443) != "ok"
              and request(backend, "connect", "lateral", policy.edge_ipv4, 8080) != "ok")
        check("WAN cannot initiate direct access to the edge", request(wan, "connect", "incoming", policy.edge_ipv4, 8080) != "ok")
        renew()
        check("original flow still live after renewal", request(backend, "exchange", "held") == "ok")
        with socket.create_connection((policy.edge_ipv4, 8080), timeout=0.6) as edge_active:
            edge_active.sendall(b"test")
            check("edge exchange is live before revocation", edge_active.recv(32) == b"test")
            egress.nft("flush set inet linkguard_rc5 live\n")
            edge_active.sendall(b"test")
            try:
                dropped = not edge_active.recv(32)
            except TimeoutError:
                dropped = True
            check("established edge flow dropped on flush", dropped)
            check("established backend flow dropped on flush", request(backend, "exchange", "held") != "ok")
            check("edge denied on host revocation", not host_connect(policy.edge_ipv4, 8080))
        host_fixture.close()
        for process in (backend, edge):
            egress.nft("flush set inet linkguard_rc5_dns live\n", pid=process.pid)
        arm()
        check("pre-expiry backend exchange", request(backend, "connect", "expiry", "11.0.0.2", 443) == "ok"
              and request(backend, "exchange", "expiry") == "ok")
        time.sleep(egress.LEASE_SECONDS + 0.2)
        check("kernel expiry blocks established backend flow", request(backend, "exchange", "expiry") != "ok")
        check("kernel deletes expired host lease without emitter", egress.nft()[1] == {})
        egress.nft('add rule inet linkguard_rc5 forward iifname "lo" drop\n')
        check("live kernel rule drift changes attestation fingerprint", egress.nft()[0] != closed_shape)
        try:
            egress.nft(policy.lease_command("delete") + policy.lease_command("add"))
        except RuntimeError:
            check("expired element cannot be renewed by delete/add", egress.nft()[1] == {})
        else:
            raise AssertionError("expired lease was recreated")
    finally:
        for process in processes:
            process.terminate()
            process.wait(timeout=2)


if __name__ == "__main__":
    peer() if sys.argv[1] == "--peer" else main()
