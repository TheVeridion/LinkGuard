# Privacy and data flow

The browser posts the URL and explicit operation choices to the same HTTPS origin in shared mode or to localhost in local mode. The edge drops query parameters on its own API routes and passes only required request headers to the backend. The application analyzes the supplied URL in memory, displays only origins for destinations and returns findings with explicit coverage. A shared bearer is read from the request without cookies or browser storage.

Passive mode does not contact the destination or reputation services. Authorized inspection in the private gateway uses HTTPS HEAD with the path and without the query by default. This can differ from real navigation, and the path may still contain sensitive data. Origin reputation uses only scheme and host. A full URL reputation decision would also need the path and query. Providers receive the origin and apply their own processing and retention policies. Uploading or querying sensitive origins should be avoided.

The Compose profiles have no backend egress. Docker stores bounded local diagnostic events. Request access logging is disabled and application events omit bodies, URLs, sensitive headers and credentials. A trusted TLS terminator may access plaintext and must apply the same data-minimization policy. See [deployment](deployment.md).

## Provider visibility and report copy

The [private gateway](gateway.pt-BR.md) enables authenticated history lookups. The default profile remains offline. Submissions are blocked by policy and provide no analytical result. In the test suite, authorized historical searches send only the selected origin to simulated providers. VirusTotal documents that API queries may add observables to its shared dataset. The visibility attached to an existing urlscan.io report describes that report. Approval of future submissions requires privacy and retention guarantees before any disclosure. Only a dated analysis within the 30-day window can support a favorable result for the queried origin. Absence of a report and stale or undated evidence leave that conclusion inconclusive. Indicators of risk remain visible regardless of age.

The **Copiar resumo sem endereços** (Copy summary without addresses) button omits URLs, hostnames, request data and credentials. It includes coverage state, verdict and aggregate findings.

[VirusTotal dataset policy](https://docs.virustotal.com/reference/scan-url) · [urlscan.io visibility levels](https://docs.urlscan.io/pages/visibility)

## RC5 development scope

Active inspection uses HEAD by default and GET only on request with explicit acknowledgement. Queries are sent only to selected canonical origins. The request never copies a previous origin's query to a new origin. Sensitive operations can be recognized only heuristically. A HEAD or GET may trigger a one-time action on the destination. Inspect only links you are authorized to use.

A caller can explicitly request the observed address in the response and then reveal it as plain text. This address describes the HTTP method and parameters actually sent. It stays in request/response and browser memory and is excluded from the sanitized copy, logs and shared caches. A partial result keeps observations before failure and labels its terminal destination unknown.

Reputation targets the explicitly selected initial or observed final origin. RDAP sends only the registrable domain to the authoritative registry. Its bounded volatile cache holds the minimal registration timestamp, not contact data, full URLs or raw RDAP responses. Domain age is contextual evidence.

## Private quick actions

Online checks send paths without query strings to visited sites. Enabled history services receive the confirmed final origin. RDAP receives the registrable domain. Passive mode only sends the input to this LinkGuard instance. Neither action inherits advanced consent. The copied summary may include domain age in days. Review tunnel, Docker and browser retention separately.
