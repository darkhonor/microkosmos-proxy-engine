# Changelog

## 0.1.0 - 2026-12-01 (unreleased)

First version. Not published; `publish = false`.

- HTTP/1.1 forward-proxy engine: `CONNECT` tunnels and absolute-form plain-HTTP forwarding, on direct routes and chained through upstream HTTP proxies.
- Injected seams: `Policy`, `Capacity`, `Resolver`, `Screen`, `Audit`, `Hop`, and `Revocation` for closing live connections.
- Every blocking step bounded by a consumer-supplied `Bounds`; no numeric defaults.
- Plain-TCP upstream-proxy leg only; HTTP/1.1 only; no zero-copy.
- Interop tests for curl and git, a benchmark harness (`cargo bench --bench connect`) and recorded results in `docs/`.
