# microkosmos-proxy-engine

An HTTP/1.1 forward-proxy engine. It parses and bounds proxy requests (`CONNECT` tunnels and absolute-form forward requests), and delegates every decision to injected seams: policy, capacity, name resolution, address screening, audit and upstream-hop headers. The engine holds no configuration of its own and performs no cryptography; its own code reads no files or environment (the bundled `SystemResolver` does, below).

## Usage

A consumer implements `Policy` (and supplies the other seams) and serves an acceptor. The complete, compiled version is [`examples/allow_all.rs`](examples/allow_all.rs); `cargo run --example allow_all -- 127.0.0.1:3128` starts it. A consumer also depends on the `http` crate, whose `HeaderName`, `HeaderValue`, `Method` and `StatusCode` appear in the seams.

```rust,ignore
struct AllowAll;

impl Policy for AllowAll {
    fn decide<'a>(&'a self, _req: &'a ProxyRequest) -> BoxFuture<'a, Decision> {
        Box::pin(async {
            Decision::Admit(Admission {
                ticket: Ticket::new("example"),
                capacity_key: CapacityKey::new("example"),
                revocation: Revocation::never(),
                route: Route::Direct,
            })
        })
    }
}

let engine = Engine::new(config, seams)?; // seams.policy = Arc::new(AllowAll), ...
engine.serve(TcpAcceptor::new(listener, None)).await?;
```

`Bounds` has no defaults: every timeout and size is the consumer's decision, and `EngineConfig::new` refuses, by field name, a zero and a duration above 100 years. `Engine::new` refuses a `Hop` whose attribution header is a framing, hop-by-hop, `Host`, `Via` or `Forwarded` name.

Interop results are in [docs/interop.md](docs/interop.md); measurements are in [docs/benchmarks.md](docs/benchmarks.md).

## Performance

Measured against NGINX (with the `proxy_connect` module) and Squid on a 4-vCPU Rocky Linux 9 guest, over loopback, each cell the mean of two runs. Setup, configurations, method and every run are in [docs/benchmarks.md](docs/benchmarks.md#rocky-linux-9-the-engine-against-nginx-and-squid).

| | Direct | Engine | NGINX 1.26.3 | Squid 5.5 |
|---|---|---|---|---|
| One-byte exchange through a new tunnel, median / p99 | 28.4 / 61.8 us | 79.5 / 121.7 us | 63.8 / 104.6 us | 115.0 / 191.9 us |
| 1 GiB through one tunnel | 11.78 GiB/s | 4.78 GiB/s | 6.89 GiB/s | 4.91 GiB/s |
| 256 concurrent tunnels x 16 MiB | 5.19 GiB/s | 3.14 GiB/s | 3.77 GiB/s | 2.42 GiB/s |
| New tunnels per second, 64 concurrent clients | 105,961 | 39,022 | 51,666 | 36,994 |
| Keeps a half-closed tunnel open | n/a | yes | no | no |

NGINX is faster than the engine on every case today.

## Roadmap

- Now: forward proxy, with optional chaining through upstream proxies.
- Later: reverse-proxy mode behind the same seams.

## Consumers

- Maknae
- Microkosmos

## Limits and residuals

- Domain fronting: the engine decides on the `CONNECT` target and never claims the TLS destination matches it.
- Chained routes weaken screening: the upstream proxy resolves the name, so the address screen and the rebinding guarantee do not apply.
- Plain HTTP is visible to the proxy: a forwarded request's URL, headers and body pass through in the clear, and a `Policy` sees the full URI.
- No zero-copy: tunnels are copied through a fixed buffer.
- HTTP/1.1 only.
- The upstream-proxy leg is plain TCP; an `https://` or Negotiate upstream cannot be chained yet.
- hyper's head buffer holds a `Proxy-Authorization` value before the engine copies it into a zeroizing `Credential`. On a chained forward the upstream proxy's Basic value is also held, outside any zeroizing buffer, in the `HeaderMap` hyper's client sends.
- The stall clock resets on any byte moved in a direction, so a one-byte trickle is bounded only by `lifetime`.
- `SystemResolver` reads the host's resolver configuration (`/etc/hosts`, nsswitch, `HOSTALIASES`, `RES_OPTIONS`, `LOCALDOMAIN`), and a lookup that times out or is cut by a revocation keeps its blocking-pool thread until the system call returns; a consumer that cannot accept that supplies its own `Resolver`.
- The loop guard covers the listener's port on the accepted local address, loopback addresses and the unspecified address; the host's other interface addresses are not covered.
- One stalled address can use the whole connect stage: `connect` bounds the stage, not each attempt.

## License

Apache-2.0. See [LICENSE](LICENSE).
