"""Inspect the local network-none container without opening an IP connection."""

import json
import os
from pathlib import Path
import socket


fields = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
caps = {key: fields[key].strip() for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")}
links = [name for _, name in socket.if_nameindex()]
assert links == ["lo"] and os.geteuid() == 10001
assert fields["NoNewPrivs"].strip() == "1" and all(int(value, 16) == 0 for value in caps.values())
assert all(line.split()[1] != "00000000" for line in Path("/proc/net/route").read_text().splitlines()[1:])
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
    sock.bind("\0rc5-local-fixture")
print(json.dumps({"kernel": os.uname().release, "uid": os.geteuid(), "links": links, "caps": caps,
                  "NoNewPrivs": 1, "unix_abstract": "bound"}))
