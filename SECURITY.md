# Security Policy

microkosmos-proxy-engine is a forward-proxy engine built for Maknae's proposed `maknae-proxy` service and, later, Microkosmos. It sits on the path between untrusted clients and the network, so we take vulnerability reports seriously and handle them privately.

## Supported Versions

The engine has not cut a release. The `main` branch is the only supported line; report against current `main`.

| Version | Supported |
|---------|-----------|
| `main`  | Yes       |
| tagged releases | none yet |

## Reporting a Vulnerability

**Do NOT open a public GitHub issue for a security vulnerability.**

Use this repository's **private vulnerability reporting**: [github.com/darkhonor/microkosmos-proxy-engine/security/advisories/new](https://github.com/darkhonor/microkosmos-proxy-engine/security/advisories/new) (GitHub → the repo's **Security** tab → **Report a vulnerability**). This keeps the conversation private between you and the maintainers until a fix is available.

Please include:

1. A description of the vulnerability.
2. The smallest steps or input that reproduce it.
3. A potential impact assessment.
4. Any suggested fix (optional).

You should receive an acknowledgement within **72 hours**, and we will work with you to understand the issue and coordinate a fix and disclosure timeline.

## What we consider high-priority

The engine decides nothing itself: every admission goes to the consumer's `Policy`, and every address on a direct route to its `Screen`. The following are treated as high severity:

- **Reaching an origin without a decision**: any request or tunnel that connects upstream without an `Admit` from the policy, including through request smuggling or a second request on a kept-alive connection; or, on a direct route, any connection to an address the screen refused.
- **An unbounded wait or unbounded resource use**: a peer that can hold a slot, a buffer or a task past the consumer's `Bounds`, or make the engine allocate without limit.
- **A panic reachable from input or configuration.** Microkosmos builds with `panic = "abort"`, where a panic ends the process. Maknae builds with `panic = "unwind"`, where it ends the one connection, which is still a defect.
- **A missing or wrong audit record**: a refusal, an opened connection or a close that is not recorded exactly once, or a record that names the wrong client, target or reason.
- **A live connection that survives revocation.**
- **Credential disclosure**: a `Proxy-Authorization` value or upstream credential reaching an event, a log, `Debug` output or the origin.
- Supply-chain or CI integrity weaknesses (dependency, build, or workflow tampering).

## Scope

The README's [Limits and residuals](README.md#limits-and-residuals) section lists what the engine knowingly does not guarantee, such as screening on chained routes. Those are known and need no report; a way to get past one of them that the section does not describe is in scope.

This policy covers the engine's own code and artifacts: the library, its fuzz targets, its benchmarks and examples, and the CI and build integrity of this repository.

It does **not** cover vulnerabilities in upstream dependencies (report those to their maintainers, for example tokio, hyper or the Rust toolchain) or in a consumer's own seam implementations, though a report of how the engine *calls* a seam or a dependency insecurely is in scope.
