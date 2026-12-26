from contextlib import nullcontext
import json
import socket
import threading

import pytest

from deploy import egress


CONFIG = {
    "backend_bridge": "lg5-back0", "edge_bridge": "lg5-edge0", "uplink": "lg5-wan0",
    "backend_ipv4": "172.28.250.2", "edge_ipv4": "172.28.251.2", "resolver_ipv4": "1.1.1.1",
    "protected_ipv4": ["203.0.114.0/24"],
}


@pytest.mark.parametrize("field,value", [
    ("backend_bridge", "x;flush ruleset"), ("edge_bridge", "lg5-back0"),
    ("uplink", "lo"), ("resolver_ipv4", "127.0.0.11"),
    ("resolver_ipv4", "203.0.114.10"), ("backend_ipv4", "::ffff:172.28.250.2"),
    ("protected_ipv4", ["example.invalid"]), ("protected_ipv4", []),
])
def test_rejects_unsafe_policy(field, value):
    with pytest.raises(ValueError):
        egress.Policy.parse({**CONFIG, field: value})


def test_policy_identity_and_containment_rules():
    policy = egress.Policy.parse(CONFIG)
    assert policy.digest == egress.Policy.parse(json.loads(json.dumps(CONFIG))).digest
    assert policy.digest != egress.Policy.parse({**CONFIG, "protected_ipv4": ["203.0.115.0/24"]}).digest
    rules = policy.host_rules(28144071)
    admits = [line for line in rules.splitlines() if line.endswith(" accept")]
    assert len(admits) >= 8
    assert all("@live" in line and "28144071" in line for line in admits)
    assert 'inet linkguard_rc5' in rules and 'bridge linkguard_rc5' in rules
    assert 'meta ibrname' in rules and 'meta obrname' in rules
    assert 'ip daddr != @blocked' in rules and 'tcp dport 443' in rules
    assert 'ct direction reply' in rules and 'ct state established' in rules
    assert '127.0.0.11' in egress.namespace_rules()


def test_kernel_fingerprint_detects_rule_order_and_ignores_lease_changes():
    table = {"table": {"family": "inet", "name": egress.TABLE, "handle": 1}}
    lease = {"set": {"family": "inet", "table": egress.TABLE, "name": "live", "type": "ifname"}}
    rule = {"rule": {"family": "inet", "table": egress.TABLE, "chain": "forward", "expr": [{"drop": None}]}}
    original = egress.kernel_view([table, lease, rule])[0]
    new_lease = {"set": {**lease["set"], "elem": [{"elem": {"val": "lg5-back0", "expires": 1600}}]}}
    assert egress.kernel_view([table, new_lease, rule]) == (original, {"lg5-back0": 1600})
    assert egress.kernel_view([table, new_lease, {"rule": {**rule["rule"], "chain": "output"}}])[0] != original
    assert egress.kernel_view([table, new_lease, rule, rule])[0] != original
    with pytest.raises(ValueError, match="flowtable"):
        egress.kernel_view([{"flowtable": {"name": "unrelated"}}])


@pytest.mark.parametrize("leases,live,valid", [
    ({"eth0": 4}, True, True), ({"eth0": 1}, True, True), ({"eth0": 0}, True, False),
    ({"eth0": 5}, True, False), ({"eth0": 2, "extra": 2}, True, False),
    ({}, True, False), ({}, False, True), ({"eth0": 2}, False, False),
])
def test_only_expected_unexpired_leases_are_trusted(leases, live, valid):
    assert egress.lease_valid({"eth0"}, leases, live) is valid


@pytest.mark.parametrize("fault", [None, "revoked", "topology", "host_drift", "host_absent", "host_expired",
                                   "backend_drift", "namespace_expired", "edge_absent"])
def test_issuer_verifies_all_scopes_and_renews_only_a_valid_session(monkeypatch, tmp_path, fault):
    controller = egress.Controller(tmp_path)
    policy = egress.Policy.parse(CONFIG)
    endpoints = [{"pid": 123, "id": [1, 2], "shape": "backend"}, {"pid": 124, "id": [1, 3], "shape": "edge"}]
    state = {"phase": "revoked" if fault == "revoked" else "active", "digest": policy.digest, "host": "host",
             "endpoints": endpoints, "links": [3, 4, 5]}
    scopes = {
        None: ("host", {policy.backend_bridge: 4, policy.edge_bridge: 4}, {"inet", "bridge"}),
        123: ("backend", {"eth0": 4}, {"inet"}),
        124: ("edge", {"eth0": 4}, {"inet"}),
    }
    updates = {
        "host_drift": (None, ("changed", scopes[None][1], {"inet", "bridge"})),
        "host_absent": (None, ("host", scopes[None][1], {"inet"})),
        "host_expired": (None, ("host", {}, {"inet", "bridge"})),
        "backend_drift": (123, ("changed", {"eth0": 4}, {"inet"})),
        "namespace_expired": (123, ("backend", {"eth0": 0}, {"inet"})),
        "edge_absent": (124, ("edge", {}, set())),
    }
    if fault in updates:
        scope, view = updates[fault]
        scopes[scope] = view

    mutated = []

    def live_nft(command=None, **options):
        scope = options.get("pid")
        if command is None:
            return scopes[scope]
        assert fault is None, "missing or inconsistent containment must never be rearmed"
        assert command.startswith("delete element") and "\nadd element" in command
        mutated.append(scope)

    monkeypatch.setattr(egress, "nft", live_nft)
    monkeypatch.setattr(egress, "topology", lambda *_: [3, 4, 6] if fault == "topology" else state["links"])
    monkeypatch.setattr(controller, "lock", nullcontext)
    monkeypatch.setattr(controller, "load", lambda: (state, policy))
    if fault is None:
        with controller.check_active() as eligible:
            assert eligible
        controller.renew()
        assert mutated == [123, 124, None]
    else:
        with pytest.raises(ValueError), controller.check_active():
            pytest.fail("issued a proof for invalid containment")
        with pytest.raises(ValueError):
            controller.renew()


def test_revocation_persists_before_flush_and_continues_on_failure(monkeypatch, tmp_path):
    controller = egress.Controller(tmp_path)
    state = {"phase": "active", "endpoints": [{"pid": 123, "id": [1, 2]}, {"pid": 124, "id": [1, 3]}]}
    flushed = []
    phases = []

    def live_nft(command=None, *, pid=None, **options):
        if command is not None:
            assert phases == ["revoked"]
            assert command.startswith("flush set inet ")
            flushed.append(pid)
            if pid is None:
                raise RuntimeError("injected kernel failure")
        return "shape", {}, {"inet"}

    def tables(_, *, pid, **options):
        name = egress.NS_TABLE if pid else egress.TABLE
        return [{"table": {"name": name, "family": "inet"}}]

    monkeypatch.setattr(egress, "kernel_objects", tables)
    monkeypatch.setattr(egress, "nft", live_nft)
    monkeypatch.setattr(egress, "namespace_id", lambda pid: [1, pid - 121])
    monkeypatch.setattr(controller, "save", lambda entry: phases.append(entry["phase"]))
    with pytest.raises(RuntimeError, match="could not confirm immediate revocation"):
        controller.revoke_locked(state)
    assert flushed == [None, 123, 124]


def test_rollback_refuses_while_managed_bridge_exists(monkeypatch, tmp_path):
    controller = egress.Controller(tmp_path)
    policy = egress.Policy.parse(CONFIG)
    monkeypatch.setattr(controller, "lock", nullcontext)
    monkeypatch.setattr(controller, "load", lambda: ({"phase": "revoked"}, policy))
    monkeypatch.setattr(egress, "run_command", lambda _: json.dumps([{"ifname": policy.edge_bridge}]))
    with pytest.raises(ValueError, match="remove the dedicated Docker networks"):
        controller.rollback()


def test_rollback_cleans_socket_left_by_dead_issuer(monkeypatch, tmp_path):
    controller = egress.Controller(tmp_path)
    policy = egress.Policy.parse(CONFIG)
    controller.statefile.touch()
    controller.proof.mkdir()
    stale = controller.proof / "policy.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as closed_issuer:
        closed_issuer.bind(str(stale))
    monkeypatch.setattr(controller, "lock", nullcontext)
    monkeypatch.setattr(controller, "load", lambda: ({"phase": "revoked"}, policy))
    monkeypatch.setattr(egress, "run_command", lambda _: "[]")
    monkeypatch.setattr(egress, "nft", lambda: ("unused", {}, set()))
    controller.rollback()
    assert not stale.exists()
    assert not controller.statefile.exists()


@pytest.mark.parametrize("verified,uid_ok,challenge,answered", [
    (True, True, b"LINKGUARD-EGRESS/1 " + b"a" * 32 + b"\n", True),
    (False, True, b"LINKGUARD-EGRESS/1 " + b"a" * 32 + b"\n", False),
    (True, False, b"LINKGUARD-EGRESS/1 " + b"a" * 32 + b"\n", False),
    (True, True, b"LINKGUARD-EGRESS/1 " + b"a" * 33 + b"\n", False),
    (True, True, b"LINKGUARD-EGRESS/1 " + b"a" * 31 + b"\n", False),
])
def test_proof_protocol_fails_closed(verified, uid_ok, challenge, answered):
    server, client = socket.socketpair()
    uid = egress.peer_uid(server)
    policy = egress.Policy.parse(CONFIG)

    def issue():
        with server:
            egress.answer(server, uid if uid_ok else uid + 1, policy.digest, lambda: nullcontext(verified))

    actor = threading.Thread(target=issue)
    client.sendall(challenge)
    client.shutdown(socket.SHUT_WR)
    actor.start()
    with client:
        try:
            response = client.recv(128)
        except ConnectionResetError:
            response = b""
    actor.join(timeout=1)
    assert not actor.is_alive()
    assert response == (challenge.rstrip(b"\n") + b" " + policy.digest.encode() + b"\n" if answered else b"")
