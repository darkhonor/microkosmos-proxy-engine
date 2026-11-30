# Interop

Real clients against the engine, on loopback.

## Automated: `cargo test --test interop`

Each test skips with a printed reason when its tool is not installed, unless `INTEROP_REQUIRE=1`, which makes a missing tool a failure; the CI `interop` job sets it.

| Test | What it proves |
|---|---|
| `curl_tunnels_and_forwards` | `curl -p --proxy` tunnels with `CONNECT`; without `-p` it forwards an absolute-form request. Both return the origin's body, and the policy saw a `Tunnel` then a `Forward`. |
| `curl_answers_the_407_challenge` | With `--proxy-user --proxy-anyauth` curl answers the `407` and the policy sees the credential on the retry. |
| `git_uses_the_proxy_with_anyauth` | `git -c http.proxy=... -c http.proxyAuthMethod=anyauth ls-remote` against a dumb-HTTP origin. `Challenged` and `Opened` carry the same peer port: the retry reuses the connection. |

Versions run: curl 8.7.1 (SecureTransport), git 2.54.0 (Apple Git-157), macOS arm64.

What git does (seen with `GIT_TRACE_CURL`): for an `http://` URL it sends a plain forward request, `GET http://<origin>/repo.git/info/refs?service=git-upload-pack`, not `CONNECT`. The first attempt carries no credential and gets the `407` with `Proxy-Authenticate: Basic`; libcurl then resends on the same connection with `Proxy-Authorization: Basic`. The test origin serves the same `<sha>\trefs/heads/main` line for that request, which is not a smart-protocol answer, so git treats the repository as dumb HTTP and parses it as `info/refs`. A matcher that checked the path's end rather than its content missed the `?service=` suffix and made git print nothing; the origin matches on `/info/refs`.

## C13: cargo through the engine

`examples/allow_all.rs` is an engine with an allow-all policy, `SystemResolver`, `PublicOnly` and a stdout audit sink.

```
cargo run --example allow_all -- 127.0.0.1:3199 &
cd <a scratch crate depending on itoa = "1">
CARGO_HOME=<fresh dir> CARGO_HTTP_PROXY=http://127.0.0.1:3199 cargo fetch
```

Run 2026-11-30 19:09 UTC on macOS arm64, cargo from rustc 1.99.1, against crates.io over the network. Result: exit 0; cargo updated the index, locked and downloaded `itoa v1.0.19`. The engine's audit sink recorded two `Opened { kind: Tunnel, route: Direct }` events, so both the index and the download went through `CONNECT` tunnels. A fresh `CARGO_HOME` forces both fetches; with a warm one cargo makes no request.
