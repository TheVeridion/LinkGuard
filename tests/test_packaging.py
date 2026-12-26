import re
from pathlib import Path


ROOT = Path(__file__).parents[1]


def test_administrative_controller_is_test_only():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    runtime, tests, candidate = re.split(r"(?m)^FROM ", dockerfile)[1:]
    assert "deploy/egress.py" not in runtime + candidate
    assert "RUN openssl version" in tests
    for stage in (tests, candidate):
        assert "uninstall --yes pip" in stage
        assert "find_spec('ensurepip') is None" in stage
        assert stage.index("uninstall --yes pip") < stage.rindex("USER 10001:10001")
    assert re.search(r"@sha256:[a-f0-9]{64} AS runtime", runtime)
    for package, version in {
        "libc6": "2.41-12+deb13u6",
        "libssl3t64": "3.5.10-1~deb13u1",
        "libzstd1": "1.5.7+dfsg-1+deb13u1",
        "passwd": "1:4.17.5-0+deb13u1",
    }.items():
        assert f"dpkg-query -W -f='${{Version}}' {package})" in runtime
        assert f"= '{version}'" in runtime
    assert "apt-get" not in runtime + candidate
    assert (ROOT / "deploy" / "egress.py").is_file()
    assert "!deploy/egress.py" in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()


def test_default_compose_identifies_rc5():
    compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    assert re.search(r"(?m)^  image: linkguard-candidate:v1\.0\.0-rc5$", compose)
    recipe = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert 'org.opencontainers.image.version="1.0.0-rc5"' in recipe


def test_test_image_gets_source_files_used_by_its_suite():
    recipe = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    runtime, tests, candidate = re.split(r"(?m)^FROM ", recipe)[1:]
    allowlist = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    copied = set()
    for instruction in re.findall(r"(?m)^COPY (.+)$", tests):
        *sources, _ = instruction.split()
        copied.update(sources)
    for name in ("Dockerfile", ".dockerignore", "compose.yaml", "deploy/egress.py", "deploy/update_bootstrap.py"):
        assert name in copied and f"!{name}" in allowlist
        assert (ROOT / name).is_file()
    assert "deploy/update_bootstrap.py" not in runtime + candidate
