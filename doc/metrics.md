# Prometheus metrics

Both routers collect metrics even when export is disabled. Set
`prometheus.url` in the shared configuration to enable Pushgateway export.
There is no HTTP scrape endpoint.

## Pushgateway configuration

The optional `prometheus.job` defaults to `sni-router` for TCP and
`sni-router-h3` for HTTP/3. Both use the hostname as the `instance` label.
A separate thread pushes metrics immediately and then every minute.
Failed pushes are logged and retried at the next interval.

Both binaries support mutual TLS with an HTTPS Pushgateway. Supply the PEM
certificate chain (leaf first) and unencrypted PEM private key together.

```textproto
prometheus: <
        url: "https://pushgateway.example.com"
        cert_file: "/etc/sni-router/metrics.crt"
        key_file: "/etc/sni-router/metrics.key"
>
```

Use the final HTTPS URL because redirects are disabled with a client
certificate. Send SIGHUP to reload the URL, job and client credentials, including
rotated files at the same paths. Each successful reload triggers an immediate
push if enabled. Remove the `prometheus` block and reload to stop future pushes.
An in-flight push can finish before the change takes effect.

## Downstream address family

The TCP, HTTP/3 and blocked connection metrics below use
`downstream_protocol="ipv4"` or `downstream_protocol="ipv6"` for the client
address family. IPv4-mapped IPv6 addresses count as IPv4. HTTP/3 traffic
from the backend uses the associated client path's family, regardless of
the backend address. `quic_errors_total` stays unsplit because a receive
error can occur before the client address is known.

Use `sum without (downstream_protocol) (rate(tcp_accept[5m]))` to combine
both families. The SNI name budgets are shared across address families.

## Blocked connections

Both routers export `blocked_total{regex,reason}`. The `regex` label is the
configured expression exactly as written, or `<default>` for the default rule.
Rules with identical expressions share a counter. A final ACL denial counts
as `reason="acl"`. Continuing to another rule does not count as a denial.
TCP records `reason="mtls_missing"` when the client omits a required
certificate and `reason="mtls_invalid"` when verification of a presented
certificate fails. HTTP/3 passes TLS through to the backend.

## TCP metrics

`tcp_accept` counts accepted connections. The `handshake_latency_ms`
histogram measures successful frontend TLS handshakes in milliseconds.

The `sni` counter records the client-provided hostname only after a routing rule
matches and its ACL accepts. Unmatched and missing names use the fixed labels
`<unknown>` and `<missing>`.

`frontend_handshake_outcomes_total{error="OK"}` counts successful TCP frontend
TLS handshakes before kTLS setup. Each outcome has the same `regex` label
as `blocked_total`, including `<default>` for the fallback rule. The label
excludes the anchors added by the router. Use
`sum by (regex) (frontend_handshake_outcomes_total)` to count all finished
attempts per rule, including failures and cancellations. Rustls errors retain their
type and subtype, such as `InvalidCertificate(UnknownIssuer)`, without
certificate names, timestamps, or arbitrary error messages. I/O failures use
the error kind. `Cancelled` includes handshake and lifetime timeouts.
Connections rejected before frontend TLS starts are excluded.

`frontend_handshakes` also records the actual TLS SNI on successful frontend
handshakes, including default frontend-TLS routes.

Metric series are retained for the lifetime of the process, even if metric
export is disabled. To bound memory use, `sni` and `frontend_handshakes` each use at most
1024 distinct client-provided names. Additional names, and names longer than
255 bytes, are counted under `<other>`. This does not affect routing.

## HTTP/3 metrics

| Metric | Meaning |
| --- | --- |
| `quic_paths_total` | Backend UDP paths created, including QUIC-LB migration paths |
| `quic_active_paths` | Retained backend UDP paths, removed on idle/lifetime cleanup |
| `quic_pending_initials` | Initial packet reassemblies awaiting SNI routing |
| `quic_pending_initial_bytes` | Buffered Initial datagram bytes across pending handshakes |
| `quic_cid_limit_total` | CID registrations refused by the per-path budget |
| `sni{sni="..."}` | ClientHellos reaching SNI routing; unmatched names use `<unknown>`, absent/unparseable names use `<missing>`, excess labels use `<other>` |
| `quic_routing_latency_ms` | Histogram from the first buffered Initial to an SNI routing decision |
| `quic_received_datagrams_total{source="client\|backend"}` | Received UDP datagrams |
| `quic_received_bytes_total{source="client\|backend"}` | Received UDP payload bytes |
| `quic_routing_dropped_datagrams_total{reason="..."}` | Datagrams discarded by routing, including null/ACL rejection, invalid packets, missing/ambiguous peers, and pending timeouts |
| `quic_errors_total{source="..."}` | Client receive errors and client/backend datagram handling errors |

A path can carry multiple QUIC connections, and QUIC-LB routing can create paths
without a ClientHello. These metrics do not measure completed TLS handshakes or
HTTP requests. Routing drops exclude kernel/socket losses and bounded send queue
losses. SNI labels for matching rules contain the client-supplied hostname, with
at most 1024 distinct names retained for the lifetime of the process. Additional
names and names longer than 255 bytes are counted under `<other>`, without
changing SNI routing. The reserved `<unknown>` and `<missing>` labels remain
available independently of that limit.

HTTP/3 handshakes waiting for backend DNS count toward the pending handshake
and byte limits. Lookup failures increment `quic_routing_dropped_datagrams_total`
with reason `backend_dns`. Expired handshakes use `pending_timeout`.

Resource drops are counted by `quic_routing_dropped_datagrams_total` with reasons
`path_limit`, `client_path_limit`, `clienthello_limit`, `pending_handshake_limit`,
`client_pending_handshake_limit`, `pending_bytes_limit`,
`crypto_fragment_limit`, and `cid_limit`. `quic_cid_limit_total` also counts
attempts to add CID aliases beyond the budget, even when the packet itself is
forwarded. `quic_pending_initial_bytes` reports current datagram buffering.
