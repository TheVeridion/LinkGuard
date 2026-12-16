# LinkGuard

LinkGuard is a privacy-focused tool for URL risk analysis using local heuristics. **v1.0.0 RC4** is the security baseline, with offline deployment validated in a laboratory. TheVeridion maintains the project under the [MIT license](LICENSE). Public release requires separate approval.

[Leia em português](README.pt-BR.md) · [Deployment](docs/deployment.md) · [Architecture and threat model](docs/architecture.md) · [Privacy](docs/privacy.md) · [Licensing](docs/licensing.md) · [Security policy](SECURITY.md) · [Project record](docs/governance/PROJECT-RECORD.md) · [Validation](docs/governance/VALIDATION.md)

## Run the local profile

Use Linux/amd64 Docker Engine or Docker Desktop with Compose and Buildx. Use Docker Engine 28 or newer for loopback port publishing. From this directory:

    docker compose --env-file .env.example build backend
    docker compose --env-file .env.example up -d --no-build --wait

Open http://127.0.0.1:18787 in your browser. The default profile provides passive review and has no backend network access. Active inspection and reputation controls remain explicit opt-ins. Network operations require a separately validated deployment with selective egress.

Inspect status with docker compose --env-file .env.example ps. Stop and remove this installation with docker compose --env-file .env.example down --volumes. If you used overlays or a project name, reuse them for each command.

## Run the test image

    docker build --platform linux/amd64 --target tests -t linkguard-tests:v1.0.0 .
    docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,size=64m linkguard-tests:v1.0.0

Building accesses the pinned official base, the Debian security package pinned by version and SHA-256, and PyPI artifacts. The final runtime omits pytest, pip and ensurepip. The lock files target CPython 3.13 on Debian 13 Linux/amd64.

A result is a review aid. Confirm sensitive requests through a channel you already trust.

## Release candidate boundaries

Offline mode is the application default, even when LINKGUARD_OFFLINE is unset. The packaged local and shared profiles enforce it. The interface disables network operations and the API keeps those operations inactive even when requested directly. The source contains opt-in inspection and reputation code for a future deployment with independently verified selective egress. The Docker Desktop lab did not validate such an online profile.

Passive review distinguishes a declared HTTPS scheme from TLS verified during an authorized HEAD inspection. The sanitized copy includes verdict, coverage and aggregate findings without URLs, hostnames or credentials. Python hash-lock changes require a separate reviewed regeneration. Dependabot only proposes Docker updates.


## Product intent clarification — 2026-12-15
The owner confirms that safe online shortened-link destination resolution and reputation queries are essential product requirements. Offline heuristics are complementary or degraded mode only. The current RC4 offline default is a temporary security restriction, not the intended final product behavior. Online functionality remains incomplete until separately security-validated; this documentation change does not enable network access. See the [project record](docs/governance/PROJECT-RECORD.md).
