# Architecture and threat model

The host publishes only the edge on IPv4 loopback. Its internal HTTP listener accepts the three application routes and relays them through the dedicated backend Unix socket. The engine gives the backend a separate network namespace with only loopback and no published ports. The socket directory is owned by UID/GID 10001 with mode 0770. The edge mount is read-only, and the volume must remain exclusive to these two services.

    Browser or approved TLS terminator -> host loopback -> edge -> Unix socket -> network-disabled backend

The normal TCP launcher retains the stage 2 peer checks. The container socket launcher recognizes the peer only on the private Unix listener. Host and Origin retain the client's authoritative values for validation by the backend. Host, Origin, media type, fetch metadata, bearer role and quotas are independently checked. The edge strips incoming forwarding headers. For native TLS it derives the HTTPS indication from TLS. For an explicitly trusted same-host terminator it accepts a single HTTPS indication on the loopback-published path. Neither mode uses forwarded IP or identity headers for authorization.

| Threat | Control | Boundary |
|---|---|---|
| Direct backend access | No backend TCP listener, no port publishing, private Unix volume. | Docker administrators and processes with access to that volume are trusted. |
| DNS rebinding or cross-origin browser requests | Exact Host/Origin checks, media type and fetch metadata, and bearer authorization in shared mode. | Local mode trusts processes that reach the host loopback port. Trusted-terminator mode also relies on isolation of the local upstream. |
| Backend SSRF | Application IP classification and connection pinning remain. Docker's none network blocks TCP egress from the backend. | The edge retains its bridge network for ingress. The edge relay has a fixed Unix upstream, but there is no host firewall policy for a compromised edge process. |
| Exhaustion | Edge limits headers/body, restricts concurrency and total time. Backend keeps admission, DNS, response size and provider quotas. | Connection limits are per process and do not replace controls on a host or external proxy. |
| Sensitive data exposure | Minimum headers, response metadata and log events. Secrets stay out of the image. | An approved TLS terminator can see requests. Its configuration and logs require separate review. |

The Compose profiles deliberately keep the backend offline. Passive review works. An opt-in active or provider operation may be blocked or unavailable. Erasing the network boundary to restore that operation is outside this design. A future egress design must prove non-public destinations cannot be contacted and preserve the existing TLS and pinning contracts.

## Pre-release hardening

The launcher creates its Unix socket with mode 0660 inside an owned 0770 directory. It refuses symlinks, foreign files and active sockets. It replaces a stale owned socket only after confirming it is no longer serving. Health checks traverse the actual edge, including TLS and hostname validation in the native TLS profile. The edge cancels its upstream work on client disconnect. A provider operation already accepted upstream cannot be revoked by this mechanism.

The edge rejects ambiguous framing metadata and recreates framing for the Unix upstream. HTTP parser and TLS work can happen before application admission. Connection acceptance, handshake and initial-header deadlines for remote ingress belong to the trusted proxy. The lab did not run request-smuggling attempts or a load campaign.

A client with access to the local publication can supply its own forwarding marker. The trusted-terminator profile assumes control of that local boundary and still verifies origin and bearer; the marker itself is not authentication. Native TLS uses the transport scheme. A real Tailscale Serve deployment has to preserve this contract and add its own access policy.
