import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import gateway_network


@pytest.mark.parametrize("resolver", ["127.0.0.11", "0.0.0.0", "169.254.1.2", "224.0.0.1", "::1"])
def test_embedded_and_special_resolvers_are_rejected(resolver):
    with pytest.raises(ValueError):
        gateway_network.policy(resolver)


def test_perimeter_checks_translated_destinations_before_forwarding():
    rules = gateway_network.perimeter_policy("9.9.9.9", {"nav0": "192.0.2.2"}, ["93.184.216.34/32"])
    assert 'type filter hook forward priority filter; policy drop;' in rules
    assert 'iifname @active iifname . ip saddr @workers' in rules
    assert 'ip daddr @protected counter name denied drop' in rules
    assert '93.184.216.34/32' in rules
    assert 'masquerade' in rules
    assert 'set active { type ifname; }' in rules


def test_operator_proof_binds_generation_and_namespace(tmp_path, monkeypatch):
    generation = "a" * 32
    proof = tmp_path / "navigation.json"
    expected = {"profile": gateway_network.PROFILE, "role": "navigation", "generation": generation, "namespace": 42}
    proof.write_text(json.dumps(expected))
    lstat = Path.lstat
    fstat = gateway_network.os.fstat
    namespace = 42

    def owned(info):
        return SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_size=info.st_size)

    def path_lstat(path):
        value = lstat(path)
        return owned(value) if path == tmp_path else value

    def file_stat(fd):
        return owned(fstat(fd))

    original_stat = gateway_network.os.stat

    def stat(path, *args, **kwargs):
        if path == "/proc/self/ns/net":
            return SimpleNamespace(st_ino=namespace)
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "lstat", path_lstat)
    monkeypatch.setattr(gateway_network.os, "fstat", file_stat)
    monkeypatch.setattr(gateway_network.os, "stat", stat)
    assert gateway_network.ready("navigation", generation, proofs=tmp_path)
    assert not gateway_network.ready("history", generation, proofs=tmp_path)
    assert not gateway_network.ready("navigation", "b" * 32, proofs=tmp_path)
    namespace = 43
    assert not gateway_network.ready("navigation", generation, proofs=tmp_path)
    namespace = 42
    proof.chmod(0o666)
    assert not gateway_network.ready("navigation", generation, proofs=tmp_path)
