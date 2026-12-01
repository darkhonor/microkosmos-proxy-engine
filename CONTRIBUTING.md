# Contributing to microkosmos-proxy-engine

Thanks for your interest in contributing. This is the **human contributor guide**: onboarding, the development workflow, and the conventions this repository follows. AI agents and tools working in this repo read [`AGENTS.md`](AGENTS.md) instead (`CLAUDE.md` is a symlink to it). Its **core principles apply to your work too**, so read it once before you start; this file is the human process around them.

The engine is a library on the path between untrusted clients and the network. Its posture is the same as its consumers': deny by default, fail closed, every wait on a peer bounded. Contributions are held to that bar.

## Code of Conduct

This project follows the [Contributor Covenant 2.1](CODE_OF_CONDUCT.md). By participating you agree to uphold it. Report conduct concerns to `conduct@maknae.io`. There is no place here for harassment or hate in any form.

## Where the guidance lives

- [`AGENTS.md`](AGENTS.md): the **core principles and conventions**. They bind human and AI work alike.
- [`README.md`](README.md): what the engine does and how a consumer uses it.
- [`docs/`](docs/): interop results and benchmark measurements, with the method behind each.
- The code and its tests: the rustdoc on each public item is the contract a consumer relies on.

## Asking for help vs. filing an issue

- **Usage questions**: start with the README and the rustdoc; if they don't answer it, file an issue framed as a docs gap.
- **Bug** (something behaves differently from what the docs say): file a bug (see below).
- **Security vulnerability**: do **not** open a public issue; see [Reporting a security vulnerability](#reporting-a-security-vulnerability).

## Reporting a bug

A bug report's most useful contents are the ones that let a maintainer *reproduce* it: what you did, what happened, what the docs led you to expect, and the smallest input that triggers it. For a proxy that usually means the exact bytes a client sent, and what the origin or upstream proxy answered.

**Reported bugs start with a failing test.** Before a fix, the first deliverable is a test that fails *for the reporter's reason*; then the fix makes that same test pass. Assert at the altitude the reporter sees: the bytes on the client's socket, the request the origin received, or the audit event the consumer recorded. Confirm you have *seen the test fail* before trusting it, and after fixing, revert the fix once to watch it go red again. An assertion never observed failing is not evidence.

## Reporting a security vulnerability

**Do not file a public issue for a vulnerability.** Use this repository's **private vulnerability reporting** (GitHub → the repo's **Security** tab → **Report a vulnerability**) so the conversation stays private until a fix ships. See [`SECURITY.md`](SECURITY.md) for the full policy, scope, and what counts as high-priority.

## Suggesting an enhancement

File an issue with a summary, the use case, and a proposed approach. Say which consumer needs it (Maknae, Microkosmos, or another), and what it does to the engine's guarantees: a new blocking step needs a bound, a new outcome needs an audit event, and a new decision belongs in a seam, not in the engine.

## Development setup

The repository is one Cargo workspace with one `Cargo.lock`: the engine at the root (the default member, so a bare `cargo` command acts on it alone), the fuzz targets in [`fuzz/`](fuzz/), and the out-of-process benchmark harness in [`tools/compare/`](tools/compare/). The toolchain is pinned in [`rust-toolchain.toml`](rust-toolchain.toml), and [`rustup`](https://rustup.rs/) installs it on first build. CI only compiles the fuzz targets; run them with [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz), which needs a nightly toolchain: `cargo +nightly fuzz run classify` (or `rewrite`).

The tools the gates need are installed by [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and [`.github/workflows/mutants.yml`](.github/workflows/mutants.yml), at the versions pinned there. Install the same versions locally: `cargo-deny`, `cargo-llvm-cov` (with the `llvm-tools` component), and `cargo-mutants`. The interop tests drive real `curl` and `git`; they skip a tool that is missing, unless `INTEROP_REQUIRE=1` is set, as it is in CI.

```bash
git clone https://github.com/darkhonor/microkosmos-proxy-engine.git   # or your fork
cd microkosmos-proxy-engine
cargo test --locked
```

## Before you push

Run what CI runs. *"CI will run it"* is not a substitute: a CI failure is something you should have caught before pushing.

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets --features fuzzing -- -D warnings
INTEROP_REQUIRE=1 cargo test --locked
cargo deny --locked --workspace check
cargo check --locked -p microkosmos-proxy-engine-fuzz
cargo llvm-cov --locked --fail-under-lines 90
cargo clippy --locked -p microkosmos-proxy-engine-compare --all-targets -- -D warnings
cargo llvm-cov --locked -p microkosmos-proxy-engine-compare --ignore-filename-regex '/(fakes|tests)\.rs$' --fail-under-lines 90
shellcheck --severity=warning tools/compare/run.sh
```

Mutation testing runs on the lines you changed; commit first, because the diff is taken against the merge base and leaves out uncommitted work:

```bash
git diff origin/main...HEAD > /tmp/change.diff
cargo mutants --features fuzzing --in-diff /tmp/change.diff
cargo mutants -p microkosmos-proxy-engine-compare --in-diff /tmp/change.diff   # when tools/compare changed
```

Every mutant it reports as missed is either killed by a new test or argued as equivalent in the PR. The `mutants` workflow runs the whole crate on demand.

Performance-sensitive changes (the copy loop, the head reader, admission) re-run `cargo bench --bench connect` and report the numbers next to the ones in [`docs/benchmarks.md`](docs/benchmarks.md); a change that should move the comparison with NGINX and Squid re-runs `tools/compare/run.sh` as [`docs/benchmarks.md`](docs/benchmarks.md) describes. Raise the open-file limit first (`ulimit -n 8192`): the benchmark holds 256 tunnels in one process, about four descriptors each, and a default soft limit of 1,024 (measured on Rocky Linux 9) makes the engine's upstream connects fail with `502`.

## Testing discipline

- **TDD**: write the failing test first, then the implementation. Much of the code is AI-implemented, so the suite doubles as mutation-proofing: prove each assertion can go red.
- **Real sockets, real decisions.** Tests drive the engine over loopback sockets with a real seam that returns a uniquely named verdict, not a mock of the engine's internals.
- **Every outcome is asserted twice**: what the client saw, and the audit event the consumer recorded.
- **Reproduce-first for bugs**: see [Reporting a bug](#reporting-a-bug).

## Commit conventions

This repo uses [Conventional Commits](https://www.conventionalcommits.org/). Common types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `ci`, `build`, `chore`. Reference issues with `Refs #NN` or `Closes #NN`.

**Work an AI agent did is disclosed.** Every commit an AI agent wrote, in whole or in part, ends with a [co-author trailer](https://docs.github.com/en/pull-requests/committing-changes-to-your-project/creating-and-editing-commits/creating-a-commit-with-multiple-authors) naming the model that did the work:

```
Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
```

A pull request with AI-authored commits says so in its description. The trailer is provenance, not a byline: the human who submits the change is responsible for it, and signs it off (below).

## Pull requests

`main` is protected: every change lands through a pull request, with the required checks green and an approving review.

1. **Branch from `main`**: `git checkout -b <type>/<short-name>`. Do not commit to `main` directly.
2. **Make the change with tests**, run the checks above, and keep commits Conventional-Commit-formatted.
3. **Open the PR**, reference related issues, and say what changed and why. Note any change to a public type, a seam, a bound, or an audit event: consumers depend on all four.
4. **Wait for review.** `hobibot` reviews PRs; address every finding, by fixing it or saying why not. A green CI run is not the review.
5. **The project owner merges.** Do not merge your own PR.

## Licensing of contributions

The engine is licensed under the [Apache License, Version 2.0](LICENSE). By submitting a contribution you agree that it is licensed under the same terms, inbound equals outbound, including the patent license in section 3 of the Apache License. There is no contributor license agreement to sign.

Every commit must carry a [Developer Certificate of Origin](https://developercertificate.org/) sign-off, which is your statement that you have the right to submit the work under this license:

```
Signed-off-by: Your Name <you@example.com>
```

`git commit -s` adds it. Every commit in a pull request carries one; pull requests opened by Dependabot are exempt. No CI check enforces it: review does, and a pull request with an unsigned commit is not merged until it is fixed.

## Code style

- **The style baseline** and its deliberate exceptions are in [`AGENTS.md`](AGENTS.md#conventions): Google's Rust style guide, then the Rust Style Guide, with the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/) binding on the public API.
- **`cargo fmt`** is strict, and **clippy warnings are errors**. `unwrap` and `expect` are denied outside tests; `unsafe` is forbidden.
- **Doc comments on every public item** (`missing_docs` is denied).
- **Comments in code** explain only what the code cannot say: a non-obvious mechanism, or the invariant a line depends on. The reasoning belongs in the commit message or the issue.

## What not to do

- **No specs or plans in the repo.** Development-process artifacts live outside it.
- **No consumer concepts in the engine.** Nothing here names Maknae's or Microkosmos's identities, policies or configuration; a consumer brings those through the seams.
- **No defaults for bounds.** Every timeout and size is the consumer's decision.
