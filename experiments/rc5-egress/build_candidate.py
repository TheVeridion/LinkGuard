"""Build a uniquely tagged Docker archive from approved local runtime layers."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import stat
import tarfile


ROOT = Path(__file__).resolve().parents[2]
BASE_SHA256 = "d204727485a98c11cb7916acee30a5243edbfb009c2e8e22ad71090477eb5c9b"
BASE_CONFIG = "blobs/sha256/bf2a711ecec570105357719cbcb4d6728561eb7963d7c95d6b72b006bbba2622"
TAG = "linkguard-gateway-lab:rc5-local"


def add(output, name, payload):
    info = tarfile.TarInfo(name)
    info.size = len(payload)
    info.mode = 0o644
    output.addfile(info, io.BytesIO(payload))


def layer():
    target = io.BytesIO()
    with tarfile.open(fileobj=target, mode="w") as output:
        paths = sorted((ROOT / "app").glob("*.py")) + sorted((ROOT / "app/data").glob("*"))
        for source in paths:
            if not stat.S_ISREG(source.lstat().st_mode):
                raise ValueError("Expected a regular source file.")
            add(output, "srv/linkguard/" + source.relative_to(ROOT).as_posix(), source.read_bytes())
    return target.getvalue()


def build(archive, result, tag=TAG):
    with archive.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != BASE_SHA256:
            raise ValueError("Runtime archive digest mismatch.")
        source.seek(0)
        with tarfile.open(fileobj=source) as previous:
            original, = json.load(previous.extractfile("manifest.json"))
            if original["Config"] != BASE_CONFIG:
                raise ValueError("Runtime configuration mismatch.")
            config = json.load(previous.extractfile(BASE_CONFIG))
            code = layer()
            digest = hashlib.sha256(code).hexdigest()
            path = f"blobs/sha256/{digest}"
            config["rootfs"]["diff_ids"].append(f"sha256:{digest}")
            config["history"].append({"created_by": "LinkGuard verified offline candidate source layer"})
            config["config"]["Labels"]["org.opencontainers.image.version"] = "1.0.0-rc5-gateway-local"
            raw = json.dumps(config, separators=(",", ":"), sort_keys=True).encode()
            config_path = f"blobs/sha256/{hashlib.sha256(raw).hexdigest()}"
            layers = original["Layers"]
            with tarfile.open(result, mode="x") as output:
                for name in layers:
                    data = previous.extractfile(name).read()
                    if name != f"blobs/sha256/{hashlib.sha256(data).hexdigest()}":
                        raise ValueError("Runtime layer digest mismatch.")
                    add(output, name, data)
                add(output, path, code)
                add(output, config_path, raw)
                add(output, "manifest.json", json.dumps([{
                    "Config": config_path, "RepoTags": [tag], "Layers": [*layers, path],
                }]).encode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    build(args.archive, args.output)
