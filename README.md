# LinkGuard

LinkGuard is a local-first, privacy-focused tool for URL risk review. It combines passive heuristics with optional HTTPS destination inspection, historical reputation lookups and RDAP domain registration data. It does not execute page scripts or guarantee that a URL is safe.

**v1.0.0 RC5 — release candidate.** The default profile is offline. For online checks, use the [authenticated private gateway](docs/gateway.pt-BR.md) in a single-instance, validated IPv4 deployment. The legacy online overlay is not supported for operational use.

**Release limits.** The [validation report](docs/validation.md) lists 15 high-severity Debian CVEs with no fix reported by the scan on 2026-12-22. Physical iPhone checks and live provider lookups are pending on this build. Keep the service private.

[Português](README.pt-BR.md) · [Deployment](docs/deployment.md) · [Architecture and threat model](docs/architecture.md) · [Privacy](docs/privacy.md) · [Licensing](docs/licensing.md) · [Security policy](SECURITY.md) · [Validation](docs/validation.md)

Maintained by TheVeridion under the [MIT license](LICENSE). Bundled third-party data has separate terms.

## Run the local profile

Use Linux/amd64 Docker Engine or Docker Desktop with Compose and Buildx. Use Docker Engine 28 or newer for loopback port publishing. From this directory:

    docker compose --env-file .env.example build backend
    docker compose --env-file .env.example up -d --no-build --wait

Open http://127.0.0.1:18787 in your browser. The default profile provides passive review and has no backend network access. Active inspection and reputation controls remain explicit opt-ins. Network operations require a separately validated deployment with selective egress.

Inspect status with docker compose --env-file .env.example ps. Stop and remove this installation with docker compose --env-file .env.example down --volumes. If you used overlays or a project name, reuse them for each command.

## Run the test image

    docker build --platform linux/amd64 --target tests -t linkguard-tests:v1.0.0-rc5 .
    docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,size=64m linkguard-tests:v1.0.0-rc5

Building uses the official base pinned by digest and hash-locked PyPI artifacts. The build checks Debian package versions inside the base. The final runtime omits pytest, pip and ensurepip. The lock files target CPython 3.13 on Debian 13 Linux/amd64.

A result is a review aid. Confirm sensitive requests through a channel you already trust.

## Release candidate boundaries

Offline mode is the application default, even when LINKGUARD_OFFLINE is unset. Online investigation uses the [private RC5 gateway](docs/gateway.pt-BR.md) with HTTPS, authentication, consent per operation and network filters. The legacy overlay remains blocked. The Python suite uses fixtures; run browser regressions with `node --test tests/browser/*.cjs`. A separate acceptance run checks live integrations. Provider submissions stay disabled pending verification of authorization and privacy.

Passive review distinguishes a declared HTTPS scheme from TLS verified during an authorized HEAD inspection. The sanitized copy includes verdict, coverage and aggregate findings without URLs, hostnames or credentials. Python hash-lock changes require a separate reviewed regeneration. Dependabot only proposes Docker updates.
