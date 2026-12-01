# Validation register / Registro de validação

## Scope

This register summarizes laboratory evidence for the approved RC4 security baseline. Scanner results apply to the versions, rules and scope tested.

| Check | Recorded outcome |
|---|---|
| Final source test suite | 145 passed; 126 prior cases plus 19 new cases; Linux test image, no network, simulated provider responses |
| Final candidate Gitleaks | No findings in extracted source tree |
| RC4 Semgrep | No findings or errors across 151 Python rules applied to seven application modules; five files excluded by scanner defaults |
| RC4 Trivy | 27 Dockerfile checks passed; no runtime Python advisories or image secrets reported; 13 distinct HIGH Debian CVEs (53 binary-package occurrences), no CRITICAL |
| OSV | Eight historical Python advisories no longer matched the queried updated versions |
| RC4 build and profiles | Pinned official Linux/amd64 base, wheels by SHA-256, fresh Compose projects; three offline profiles, desktop and mobile viewport tested; synthetic TLS terminator |
| Final delta | Offline default and recent reputation evidence only; no dependency, Dockerfile or Compose changes |
| Remaining validation | A fresh runtime build for a distribution artifact and separate validation of production proxy, selective egress and authenticated providers for online deployment |

## Residual risk acceptance for offline review

The local RC4 assessment records the HIGH Debian matches in ncurses, OpenSSL QUIC, SQLite, systemd-homed, libacl, util-linux and Perl Archive-Tar. The application does not expose the affected terminal, QUIC, database, privileged mount/cgroup, ACL or archive-processing operations; systemd-homed is absent. These are conditional applicability judgments, not claims that the packages are vulnerability-free. Keep updates under review and reassess whenever deployment scope changes.

Other build and native dependency limitations remain: the pip-vendored setuptools matches concern unused build paths; the pydantic-core source dependency graph has a Rust URL crate advisory assessed as outside the exercised string-validation flow. The source graph does not prove the exact native wheel contents. Do not silently suppress future findings.

## Scope of the offline validation

Provider responses used fixtures and the TLS terminator was synthetic. A production deployment requires its own admission limits and proxy validation. The edge ingress network alone does not enforce egress for a compromised edge. The offline verdict covers signals available to local analysis. Keep detailed laboratory evidence and infrastructure metadata outside the source tree.
