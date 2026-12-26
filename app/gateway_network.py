"""IPv4 namespace policy and readiness for the dedicated gateway deployment."""

import ipaddress
import json
import os
from pathlib import Path
import re
import stat


PROFILE = "linkguard-gateway-ipv4-v1"
TABLE = "linkguard_gateway"
PERIMETER = "linkguard_perimeter"
ROLES = ("navigation", "history")
PROOFS = Path("/run/linkguard-gateway-policy")
SOCKETS = Path("/run/linkguard-gateway")
PROTECTED = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
)


INGRESS_POLICY = """
table inet linkguard_ingress {
  chain input {
    type filter hook input priority filter; policy drop;
    iifname "eth0" ip protocol tcp tcp dport 8443 ct state { new, established } accept
  }
  chain output {
    type filter hook output priority filter; policy drop;
    oifname "eth0" ip protocol tcp tcp sport 8443 ct direction reply ct state established accept
  }
  chain forward { type filter hook forward priority filter; policy drop; }
}
"""


def interface_name(interface):
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,15}", interface, re.ASCII):
        raise ValueError("Invalid gateway interface.")
    return interface


def resolver_ip(value):
    address = ipaddress.IPv4Address(value)
    if address.is_loopback or address.is_unspecified or address.is_link_local or address.is_multicast or address.is_reserved:
        raise ValueError("A dedicated, non-local resolver is required.")
    return address


def exclusions(dns, protected):
    blocks = [ipaddress.IPv4Network(item) for item in (*PROTECTED, *protected, f"{dns}/32")]
    return ", ".join(map(str, ipaddress.collapse_addresses(blocks)))


def policy(resolver, protected=(), *, interface="eth0"):
    """Install only in the worker's namespace before enabling the workload."""
    interface = interface_name(interface)
    dns = resolver_ip(resolver)
    blocked = exclusions(dns, protected)
    return f"""
table inet {TABLE} {{
  set protected {{ type ipv4_addr; flags interval; elements = {{ {blocked} }}; }}
  counter denied {{}}
  counter pmtud {{}}
  chain input {{
    type filter hook input priority filter; policy drop;
    iifname "{interface}" ip saddr {dns} udp sport 53 ct direction reply ct state established accept
    iifname "{interface}" ip saddr {dns} tcp sport 53 ct direction reply ct state established accept
    iifname "{interface}" ip protocol icmp icmp type destination-unreachable icmp code frag-needed ct state related counter name pmtud accept
    iifname "{interface}" ip saddr @protected drop
    iifname "{interface}" ip protocol tcp tcp sport 443 ct direction reply ct state established accept
  }}
  chain output {{
    type filter hook output priority filter; policy drop;
    fib daddr type {{ local, broadcast, multicast }} counter name denied drop
    oifname "{interface}" ip daddr {dns} udp dport 53 ct direction original ct state {{ new, established }} accept
    oifname "{interface}" ip daddr {dns} tcp dport 53 ct direction original ct state {{ new, established }} accept
    ip daddr @protected counter name denied drop
    oifname "{interface}" ip protocol tcp tcp dport 443 ct direction original ct state {{ new, established }} accept
    counter name denied drop
  }}
  chain forward {{
    type filter hook forward priority filter; policy drop;
  }}
}}
"""


def perimeter_policy(resolver, workers, protected=(), *, uplink="eth0"):
    """Filter the routed tuple after destination NAT and before source NAT."""
    dns = resolver_ip(resolver)
    uplink = interface_name(uplink)
    blocked = exclusions(dns, protected)
    peers = ", ".join(f'"{interface_name(device)}" . {ipaddress.IPv4Address(ip)}' for device, ip in workers.items())
    return f"""
table inet {PERIMETER} {{
  set protected {{ type ipv4_addr; flags interval; elements = {{ {blocked} }}; }}
  set workers {{ type ifname . ipv4_addr; elements = {{ {peers} }}; }}
  set active {{ type ifname; }}
  counter denied {{}}
  counter translated {{}}
  chain input {{ type filter hook input priority filter; policy drop; }}
  chain output {{
    type filter hook output priority filter; policy drop;
    oifname @active ip protocol icmp icmp type destination-unreachable icmp code frag-needed ct state related accept
  }}
  chain forward {{
    type filter hook forward priority filter; policy drop;
    iifname @active iifname . ip saddr @workers oifname "{uplink}" ct direction original jump destinations
    iifname "{uplink}" oifname @active oifname . ip daddr @workers ip protocol icmp icmp type destination-unreachable icmp code frag-needed ct state related accept
    iifname "{uplink}" oifname @active oifname . ip daddr @workers ct direction reply ct state established accept
    counter name denied drop
  }}
  chain destinations {{
    ip daddr {dns} ct original ip daddr {dns} udp dport 53 ct original proto-dst 53 ct state {{ new, established }} accept
    ip daddr {dns} ct original ip daddr {dns} tcp dport 53 ct original proto-dst 53 ct state {{ new, established }} accept
    ip daddr @protected counter name denied drop
    ip protocol tcp tcp dport 443 ct original proto-dst 443 ct state {{ new, established }} accept
    counter name denied drop
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    iifname @active iifname . ip saddr @workers oifname "{uplink}" counter name translated masquerade
  }}
}}
"""


def read_generation(directory):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(directory / "generation", flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != 32:
            raise ValueError("Invalid generation file.")
        value = stream.read(33)
    if not re.fullmatch(rb"[0-9a-f]{32}", value):
        raise ValueError("Invalid generation.")
    return value.decode("ascii")


def ready(role, generation=None, *, proofs=PROOFS, sockets=SOCKETS):
    """Read an operator record. Workers additionally bind it to their live namespace and generation."""
    if role not in ROLES:
        return False
    try:
        directory = proofs.lstat()
        if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or directory.st_mode & 0o022:
            return False
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(proofs / f"{role}.json", flags), "rb") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 512:
                return False
            record = json.loads(file.read(513))
        current = generation if generation is not None else read_generation(sockets / role)
        return (record["profile"] == PROFILE and record["role"] == role and record["generation"] == current
                and re.fullmatch(r"[0-9a-f]{32}", current) is not None and type(record["namespace"]) is int
                and record["namespace"] > 0
                and (generation is None or record["namespace"] == os.stat("/proc/self/ns/net").st_ino))
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return False
