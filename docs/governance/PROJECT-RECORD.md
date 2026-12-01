# Project history and release decisions / Histórico e decisões de release

## Origin / Origem

LinkGuard originated as the owner's initiative to examine shortened links before opening them: identify observed destinations, correlate risk indicators from reputation services and automate interpretation. Development was AI-assisted. TheVeridion authorized the MIT license and described the recovered code as originating in this initiative. The copyright notice uses the owner’s public identity. Public release requires separate approval. Third-party notices and redistribution obligations remain applicable.

## Review chronology / Histórico de revisão

| Stage | Scope | Reported passing tests |
|---|---|---:|
| Initial audit | Recovered application; 16 confirmed findings and 3 potential findings. No publication approved. | — |
| 1 | Destination validation and IP pinning, bounded network work, explicit consent, reputation coverage | 47 |
| 2 | Authentication, origin and host validation, quotas, safe errors, CSP and logging | 87 |
| 3 | Reconstructed Docker recipe, locked dependencies, Unix socket isolation and three offline deployment profiles | 101 |
| 4 (RC4) | Seven additional review findings addressed, dependency remediation, scanners, usability and offline deployment validation | 126 |
| RC4 final | Offline by default even without environment configuration; recent dated reputation required for favorable evidence | 145 |

This chronology records laboratory validation of the release candidate. The RC4 is the approved security baseline.

## Architecture decisions / Decisões arquiteturais

- Default to passive offline analysis and explicit authorization for external operations. No persistent analysis history or telemetry exporter.
- Keep the backend network-disabled in the packaged profiles; use a fixed Unix socket upstream, restricted edge ingress, non-root services and bounded resources/logs.
- Preserve TLS hostname verification and destination pinning for any future authorized online deployment. Reputation of an origin is not verification of a full URL; HEAD without the query may differ from navigation.
- Pin base-image and package artifacts; separate development dependencies. Review lock updates and retain component notices.
- Avoid new frameworks, databases, providers or custom network infrastructure without demonstrated need.
- Prioritize distribution of source and the build recipe. Keep release candidate review private until an explicit public-release decision.

## Release gates / Critérios de publicação

- Candidate source integrity and provenance: use the approved RC4 inventory and verify the release candidate against it. Keep detailed internal release evidence outside the source tree.
- Offline scope: laboratory validation of local, native TLS and synthetic TLS terminator profiles. Final source tests passed; no fresh runtime build or deployment validation was performed by the final narrow intervention.
- Online scope: NOT approved. Selective IPv4/IPv6 egress, approved DNS and production proxy validation are outstanding; provider contracts were tested with fixtures, not authenticated live calls.
- Public source: final staged-tree and Git history secret review, licensing/third-party obligations and explicit owner approval required.

## Roadmap / Próximos passos

The packaged RC4 profiles provide passive analysis, with laboratory validation for offline deployment. Restoring online functionality and implementing RDAP are separate future work. Online deployment requires separate validation of selective egress, TLS, IP pinning and provider behavior.
