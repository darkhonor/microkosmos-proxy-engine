# Benchmarks

`cargo bench --bench connect` starts the engine and a loopback sink origin in one process and prints three measurements. The engine runs an allow-all policy, a literal-address resolver, no screening and no audit sink, so the numbers are the engine's own cost plus loopback.

- (a) Added latency of `CONNECT`: 1,000 sequential tunnels (connect, the `200`, one byte out, half-close, one byte back) against 1,000 direct connections that do the same exchange. Median and p99 of each, and the difference of the medians and of the p99s.
- (b) One tunnel moving 1 GiB to the sink.
- (c) 256 concurrent tunnels moving 16 MiB each. The tunnels are opened 32 at a time and held open; the clock starts when every tunnel is open, so it times the transfer and not the loopback accept queue.

## Environment

| | |
|---|---|
| Date | 2026-11-30 (UTC) |
| CPU | Apple M4, 10 cores |
| Memory | 16 GiB |
| OS | macOS 27.2.1 (26B131), arm64 |
| Toolchain | rustc 1.99.1, `cargo bench` (release profile) |
| Network | loopback only |

## Results

| | Run 1 | Run 2 |
|---|---|---|
| (a) direct, median / p99 | 88.6 us / 241 us | 88.3 us / 242 us |
| (a) tunnel, median / p99 | 243 us / 264 us | 243 us / 264 us |
| (a) tunnel minus direct: medians / p99s | 155 us / 22 us | 155 us / 21 us |
| (b) 1 GiB, one tunnel | 595 ms (1.68 GiB/s) | 597 ms (1.68 GiB/s) |
| (c) 256 x 16 MiB | 1.55 s (2.58 GiB/s) | 4.40 s (0.91 GiB/s) |

Two runs of the same binary, minutes apart. (a) and (b) repeat to within 1%. (c) did not: across further runs on this machine it ranged from about 1.5 s to about 6.5 s, and the cause is not established. The difference of the p99s in (a) is not a tail latency: it is small because the direct connection's p99 includes loopback outliers the tunnel run did not draw. Read the added latency from the medians.

Repeated runs exhaust macOS's ephemeral ports (the benchmark opens 2,000 short connections before (b)); wait about a minute between runs. `Can't assign requested address` from the benchmark means that, not an engine fault.

## NGINX

Not run. `nginx` is not installed on this machine, and stock NGINX has no `CONNECT` support; the reference setup needs a third-party `proxy_connect` module. When one is available, run it on the same host against the same sink and add its figures here.
