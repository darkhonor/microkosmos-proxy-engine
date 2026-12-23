# Changelog

## 0.1.0 - 2026-12-01 (unreleased)

First version. Not published; `publish = false`.

- HTTP/1.1 forward-proxy engine: `CONNECT` tunnels and absolute-form plain-HTTP forwarding, on direct routes and chained through upstream HTTP proxies.
- Injected seams: `Policy`, `Capacity`, `Resolver`, `Screen`, `Audit`, `Hop`, and `Revocation` for closing live connections.
- Every blocking step bounded by a consumer-supplied `Bounds`; no numeric defaults.
- Plain-TCP upstream-proxy leg only; HTTP/1.1 only; no zero-copy.
- A `Decision::Challenge` realm that is not printable ASCII is refused with `500` and an audited `invalid realm`, the same as a realm with a control character (http 1.6 floor).
- Interop tests for curl and git, a benchmark harness (`cargo bench --bench connect`) and recorded results in `docs/`.
- A `Revocation` that fires after `Admit` and before the relay opens now ends the admission at once, wherever the engine is: resolving, connecting to the target or an upstream proxy, or waiting on the upstream proxy's `CONNECT` answer. Nothing more goes upstream: a revocation seen before the connect opens no connection, and one seen before a forwarded request or a chained `CONNECT` head is written sends no byte. The client gets `403` (`revoked`) or `503` (`reclaimed`), the consumer one `Refused` event at the stage reached, and the capacity slot is released. A forwarded exchange revoked after it opens is closed before its first byte is written (#13).
