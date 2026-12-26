"""One live end-to-end check of the installed gateway from WSL with Windows Edge."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from deploy import gateway_provision as provision


def verify(args, config):
    port = 28791
    token = secrets.token_urlsafe(40)
    cert = config / "cert.pem"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", config / "key.pem", "-out", cert], check=True, capture_output=True)
    public = subprocess.check_output(["openssl", "x509", "-in", cert, "-pubkey", "-noout"])
    der = base64.b64decode(b"".join(public.splitlines()[1:-1]), validate=True)
    pin = base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")
    (config / "authority.env").write_text(
        "LINKGUARD_MODE=shared\nLINKGUARD_BIND=127.0.0.1\nLINKGUARD_TRUSTED_PROXY=127.0.0.1\n"
        f"LINKGUARD_SHARED_ORIGIN=https://127.0.0.1:{port}\nLINKGUARD_EXTERNAL_TOKEN={token}\n"
        f"LINKGUARD_ANALYSIS_TOKEN={secrets.token_urlsafe(40)}\nLINKGUARD_OFFLINE=false\n", encoding="ascii")
    if args.reputation or args.urlscan_only:
        names = ("urlscan",) if args.urlscan_only else ("virustotal", "urlscan")
        for name in names:
            source = (args.reputation or args.urlscan_only) / name
            (config / name).write_text(provision.private_file(source), encoding="ascii")
    for path in config.iterdir():
        path.chmod(0o600)
    supervisor = subprocess.Popen([
        sys.executable, "-B", ROOT / "deploy/gateway_provision.py", "--config", config,
        "--image", args.image, "--resolver", args.resolver, "--nft-packages", args.nft_packages,
        "--online", "--https-port", str(port),
        *[arg for block in args.protect for arg in ("--protect", block)],
    ], stdout=subprocess.PIPE, text=True)
    try:
        if not select.select([supervisor.stdout], [], [], 70)[0] or " ready " not in supervisor.stdout.readline():
            raise RuntimeError("Private gateway not ready.")
        result = subprocess.run(["node.exe", "experiments/rc5-egress/verify_edge.cjs"], text=True,
                                input=json.dumps(dict(token=token, pin=pin, redirect=args.redirect,
                                                      reputation=bool(args.reputation), urlscan=bool(args.urlscan_only))), timeout=100)
        return result.returncode
    finally:
        supervisor.terminate()
        if supervisor.wait(timeout=70) != 0:
            raise RuntimeError("Gateway shutdown failed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--nft-packages", type=Path, required=True)
    parser.add_argument("--resolver", required=True)
    parser.add_argument("--protect", action="append", default=[])
    parser.add_argument("--redirect", action="store_true", help="One HTTPBingo HTTPS relative redirect.")
    provider = parser.add_mutually_exclusive_group()
    provider.add_argument("--urlscan-only", type=Path, help="Recheck only urlscan for example.com using a private directory.")
    provider.add_argument("--reputation", type=Path, help="Private key directory. Query example.com via RDAP, VT and urlscan.")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="linkguard-verify-") as room:
        raise SystemExit(verify(parser.parse_args(), Path(room)))
