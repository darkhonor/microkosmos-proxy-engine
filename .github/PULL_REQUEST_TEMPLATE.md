## What and why

Closes #

## Seam, API and guarantee impact

None / describe: a public type, a seam, a bound, an audit event, slot accounting.

## Evidence

- [ ] tests before implementation; a reported defect has a failing test first
- [ ] `cargo fmt --all --check` and `cargo clippy --locked --all-targets --features fuzzing -- -D warnings` clean
- [ ] `INTEROP_REQUIRE=1 cargo test --locked` passes
- [ ] in-diff mutation run (`cargo mutants --features fuzzing --in-diff`, diff against the merge base): state `N caught, N unviable, 0 timeout, 0 missed`, or name each missed mutant and why it is equivalent
- [ ] a performance-sensitive change re-ran the benchmarks and reports them next to docs/benchmarks.md
- [ ] every commit carries a `Signed-off-by` (DCO)

## AI disclosure

- [ ] no AI agent wrote any of this change
- [ ] an AI agent wrote some or all of it, and every such commit carries a `Co-Authored-By:` trailer naming the model
