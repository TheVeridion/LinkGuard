# Privacy and data flow

The browser posts the URL and explicit operation choices to the same HTTPS origin in shared mode or to localhost in local mode. The edge drops query parameters on its own API routes and passes only required request headers to the backend. The application analyzes the supplied URL in memory, displays only origins for destinations and returns findings with explicit coverage. A shared bearer is read from the request without cookies or browser storage.

Passive mode does not contact the destination or reputation services. If authorized and available in a future egress deployment, active inspection would send HTTPS HEAD with the path and without the query. This can differ from real navigation, and the path may still contain sensitive data. Origin reputation uses only scheme and host. A full URL reputation decision would also need the path and query. Providers would receive the origin and apply their own processing and retention policies. Uploading or querying sensitive origins should be avoided.

The Compose profiles have no backend egress. Docker stores bounded local diagnostic events. Request access logging is disabled and application events omit bodies, URLs, sensitive headers and credentials. A trusted TLS terminator may access plaintext and must apply the same data-minimization policy. See [deployment](deployment.md).

## Provider visibility and report copy

VirusTotal documents that API lookups and submissions can add observables to its shared dataset. Both operations can disclose the origin. For urlscan.io, the application requests private visibility and accepts confirmation only when the reply reports private visibility. The service still receives the origin and may retain it under its policies. Only a dated analysis classified as recent, within the 30-day window, can support a favorable reputation result. Stale or undated negative results remain inconclusive and still show available counts or scores and the date status. Indicators of risk remain visible regardless of age. These provider contracts were tested with synthetic fixtures, without authenticated live calls.

The Copy sanitized report button omits URLs, hostnames, request data and credentials. It includes coverage state, verdict and aggregate findings.

[VirusTotal dataset policy](https://docs.virustotal.com/reference/scan-url) · [urlscan.io visibility levels](https://docs.urlscan.io/pages/visibility)
