# Deployment and rebuild

## Installation, updates and shutdown

Run the commands in the [README](../README.md) from the candidate directory with Docker Engine 28 or newer, Compose and Buildx on Linux/amd64. The Dockerfile pins the official Python/Debian base by the platform-specific manifest digest. The runtime and test locks name exact PyPI versions and wheel hashes. The build verifies glibc, OpenSSL, zstd and passwd against the expected versions in the pinned base. It removes pip and ensurepip from the final application and test stages after installation. Review the digest, package checks and both lock files together when updating.

For a clean verification use the Compose build with --no-cache, then run Compose up with --no-build and --wait. All Docker builds start from this recipe. Build timestamps and attestations may change image IDs even when inputs are pinned. Use a new, reviewed tag for an update. Rebuild, rerun the offline suite, check health and then replace a candidate deployment through its own project name. To stop without removing the project, use Compose stop. To remove it, use Compose down --volumes with the same project name, files and explicit environment file. Do not run cleanup against a different deployment.

## Shared profiles

Use a private explicit environment file based on .env.example. Set the HTTPS origin without a path, the local port, and a random analysis bearer. Supply a distinct external-operations bearer only if that role is needed. Use a secret injection mechanism in production. Keep secret values and TLS keys outside the build context, source archive and Git history.

For native TLS, set LINKGUARD_TLS_CERT_FILE and LINKGUARD_TLS_KEY_FILE to absolute paths outside the candidate tree. Mount them read-only and make them readable only to the service account and necessary administrators. The certificate must cover the public origin. Use:

    docker compose --env-file .env.shared -f compose.yaml -f compose.shared.yaml -f compose.tls.yaml up -d --no-build --wait

For an approved same-host TLS terminator, explicitly set LINKGUARD_TRUST_LOCAL_TERMINATOR=true and use:

    docker compose --env-file .env.shared -f compose.yaml -f compose.shared.yaml up -d --no-build --wait

This profile expects the trusted proxy to connect to the IPv4 loopback publication, keep the external Host and Origin, and replace client-supplied forwarding headers with exactly one X-Forwarded-Proto: https. Other forwarded identity and address headers do not grant access. A local process able to access that socket path or the localhost ingress belongs to the trusted host boundary. Preserve bearer authorization and the route root. Apply proxy ACLs and never expose the loopback backend via a public tunnel. Tailscale Serve in HTTPS and TCP-upstream-to-loopback configuration fits this contract if the installed version preserves these headers. Verify the actual proxy before use. [Serve documentation](https://tailscale.com/docs/reference/tailscale-cli/serve) · [Tailscale upstream request handling](https://raw.githubusercontent.com/tailscale/tailscale/main/ipn/ipnlocal/serve.go)

## Edge and host controls

- Only the edge publishes a port, on 127.0.0.1. The backend has network mode none and a private Unix socket. Docker Desktop can forward the host loopback port to the edge listener in its VM without changing backend networking. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing)
- The edge accepts at most 64 headers and 16 KiB of parsed header bytes, 64 KiB of request body before forwarding and 128 KiB of upstream body. It uses one worker, a connection/task limit of 16, backlog 64, a 3-second keepalive and a 15-second request budget. The backend retains its more restrictive per-operation limits. Apply equivalent or stricter limits at any front proxy. TLS handshakes and malformed requests rejected by the HTTP parser can close the connection before application response handling.
- Both services use non-root UID/GID, all capabilities dropped, no-new-privileges, read-only root filesystem, 0.5 CPU, 256 MiB and 64 PIDs. Health checks validate the Unix backend and availability of the edge listener. Preserve socket volume ownership and keep other containers off the edge network and socket volume.
- Docker local log driver limits storage to three files of at most 10m each. This is a size and count policy. If you export logs, sanitize and restrict access before storage, enforce a calendar expiry of at most seven days, and apply the same rules to the external proxy. Containers and their local logs are removed at shutdown with down.
- Active inspection and provider calls are unavailable in the installed offline profiles. Any future network-enabled backend needs an approved resolver, HTTPS egress controls, verified IP pinning/TLS and explicit denial of private, shared, link-local, metadata and special ranges. Link-local, shared and internal routes vary by host. Host or VM firewall policy for the edge is external to this recipe. Validate it on Docker Desktop rather than assuming Linux host firewall behavior applies.

## Selective egress gate

An unset LINKGUARD_OFFLINE defaults to true. For online operation use the [private gateway](gateway.pt-BR.md). The legacy profile remains blocked even with LINKGUARD_OFFLINE=false. The default and shared Compose profiles keep the backend offline. The test suite uses an in-process egress double and simulated providers.

## Legacy compose.online.yaml laboratory

The online overlay uses two dedicated Linux bridges, with the Unix socket retained between services. See the [operator runbook and acceptance matrix in Portuguese](rc5-egress.pt-BR.md) for installation, proof, revocation and rollback. The host operator installs default-deny before the services attach. The administrative issuer checks live nftables rules and leases on the host and in both container network namespaces before responding to the application's nonce. No provider credentials are required for the isolation tests.

This legacy overlay still awaits validation. The WSL2 packet tests exercised the inet family and recorded a missing bridge family. Native Engine forwarding, Docker NAT, remote ingress and authenticated provider operations remain acceptance tests.

| Snapshot | Source | SHA-256 |
|---|---|---|
| Public Suffix List, 2026-12-01 | [Public Suffix List](https://publicsuffix.org/list/public_suffix_list.dat) | dc6d52a97cb663101062f9448d2180900a6c328c20d2c27407626d59e67488a3 |
| RDAP DNS bootstrap, 2026-11-20 UTC | [IANA](https://data.iana.org/rdap/dns.json) | 85c09e5c0ddeb09fe657aefc122d48ddb66ca20dc30ea7f6035d4dee849bd49d |
