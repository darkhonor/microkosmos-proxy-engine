# Benchmarks

`cargo bench --bench connect` starts the engine and a loopback sink origin in one process and prints three measurements. The engine runs an allow-all policy, a literal-address resolver, no screening and no audit sink, so the numbers are the engine's own cost plus loopback.

- (a) Added latency of `CONNECT`: 1,000 sequential tunnels (connect, the `200`, one byte out, half-close, one byte back) against 1,000 direct connections that do the same exchange. Median and p99 of each, and the difference of the medians and of the p99s.
- (b) One tunnel moving 1 GiB to the sink.
- (c) 256 concurrent tunnels moving 16 MiB each. The tunnels are opened 32 at a time and held open; the clock starts when every tunnel is open, so it times the transfer and not the loopback accept queue.

## macOS: environment

| | |
|---|---|
| Date | 2026-11-30 (UTC) |
| CPU | Apple M4, 10 cores |
| Memory | 16 GiB |
| OS | macOS 27.2.1 (26B131), arm64 |
| Toolchain | rustc 1.99.1, `cargo bench` (release profile) |
| Network | loopback only |

## macOS: results

| | Run 1 | Run 2 |
|---|---|---|
| (a) direct, median / p99 | 88.6 us / 241 us | 88.3 us / 242 us |
| (a) tunnel, median / p99 | 243 us / 264 us | 243 us / 264 us |
| (a) tunnel minus direct: medians / p99s | 155 us / 22 us | 155 us / 21 us |
| (b) 1 GiB, one tunnel | 595 ms (1.68 GiB/s) | 597 ms (1.68 GiB/s) |
| (c) 256 x 16 MiB | 1.55 s (2.58 GiB/s) | 4.40 s (0.91 GiB/s) |

Two runs of the same binary, minutes apart. (a) and (b) repeat to within 1%. (c) did not: across further runs on this machine it ranged from about 1.5 s to about 6.5 s, and the cause is not established. The difference of the p99s in (a) is not a tail latency: it is small because the direct connection's p99 includes loopback outliers the tunnel run did not draw. Read the added latency from the medians.

Repeated runs exhaust macOS's ephemeral ports (the benchmark opens 2,000 short connections before (b)); wait about a minute between runs. `Can't assign requested address` from the benchmark means that, not an engine fault.

## Rocky Linux 9: the engine against NGINX and Squid

The same exchanges, run out of process so that other proxies can be measured under the same load. Every proxy, the load generator and the sink run on one host, over loopback.

### Environment

| | |
|---|---|
| Date | 2026-11-30 (UTC) |
| Host | KVM guest, 4 vCPU (AMD EPYC-Turin), 7.2 GiB |
| OS | Rocky Linux 9.8, kernel 5.14.0-687.10.1.el9_8.0.1, x86_64 |
| Toolchain | rustc 1.99.1, release profile |
| Engine | the v0.1.0 source (merged as `a4ed32a`), run as its own process with the seams and `Bounds` of `benches/connect.rs`: allow-all policy, literal-address resolver, no screening, no audit sink, a 16 KiB copy buffer; tokio multi-thread runtime, one worker per vCPU |
| NGINX | 1.26.3 (signature-checked tarball), built with gcc 11.5.0 and the third-party [`ngx_http_proxy_connect_module`](https://github.com/chobits/ngx_http_proxy_connect_module) at v0.0.7 (`4f0b6c2`), patch `proxy_connect_rewrite_102101.patch`; `worker_processes auto` (4) |
| Squid | 5.5 (`squid-5.5-27.el9_9.1`, the AppStream package), `workers 4`, started as root and dropping to `squid` |
| Limits | `ulimit -n 65536` for every process; `net.ipv4.tcp_tw_reuse = 2` (the default: reuse on loopback) |

The configurations are [`tools/compare/nginx.conf`](../tools/compare/nginx.conf) and [`tools/compare/squid.conf`](../tools/compare/squid.conf). The NGINX module needs `proxy_buffers` alongside `proxy_buffer_size`. `nginx.conf` also sets `pid` and `error_log` to paths under the `-p` prefix, so that it runs unprivileged from any directory; neither is on the measured path.

NGINX was built from source:

```bash
curl -O https://nginx.org/download/nginx-1.26.3.tar.gz
curl -O https://nginx.org/download/nginx-1.26.3.tar.gz.asc
gpg --verify nginx-1.26.3.tar.gz.asc nginx-1.26.3.tar.gz   # keys: https://nginx.org/en/pgp_keys.html
tar xzf nginx-1.26.3.tar.gz
git clone https://github.com/chobits/ngx_http_proxy_connect_module.git
git -C ngx_http_proxy_connect_module checkout 4f0b6c2      # v0.0.7
cd nginx-1.26.3
patch -p1 < ../ngx_http_proxy_connect_module/patch/proxy_connect_rewrite_102101.patch
./configure --with-threads --without-http_rewrite_module --add-module=../ngx_http_proxy_connect_module
make
```

### Method

A load generator opens each connection, sends `CONNECT <sink> HTTP/1.1`, waits for the `200`, then runs one of four cases against a sink origin. The sink, the engine and the load generator are the binaries of [`tools/compare`](../tools/compare/) (`xb-sink`, `xb-engine`, `xb-load`), each its own process. The figures below were recorded with their predecessor, a build of the same code outside the repository; the shipped binaries were then compared with it on the same host, three alternating runs each against a repeat of the predecessor, and no figure moved consistently in one direction across repeated comparisons; `TCP_NODELAY` is set on every client socket. The crate documentation lists the behaviours the figures depend on. Each case runs under one watchdog, armed once around the whole case with the case's clock started inside it; in (a) and (b), whose measured work runs on the watchdog's own task, its timer is polled each time a measured operation waits. Three changes from the build that recorded the figures below reach a clock: that watchdog; the removal of a read of the `XB_FRAMED` environment variable from inside every timed exchange; and a 16 KiB cap on the `CONNECT` reply head, one length comparison per byte of the reply.

- (a) 200 warm-up tunnels, then 1,000 sequential tunnels, each moving one byte to the sink and one byte back. Median and p99 of the whole exchange, `CONNECT` included.
- (b) One tunnel moving 1 GiB to the sink.
- (c) 256 tunnels moving 16 MiB each, opened 32 at a time and held open; the clock starts when all are open.
- (d) 64 concurrent workers, each running 200 one-byte exchanges as in (a): tunnels per second, with the median and p99 of each exchange.

**Framed, not half-closed.** `benches/connect.rs` ends each exchange by half-closing: the client shuts down its sending side, and the sink answers once it reads end-of-stream. NGINX and Squid both close the whole tunnel when the client half-closes, before the sink's answer comes back, so that exchange cannot complete through them. These runs therefore frame it: the client sends an 8-byte length, then the payload, and the sink answers once it has read that many bytes. Nobody half-closes. The direct and engine figures below use the same framed exchange.

To repeat the runs:

```bash
NGINX_BIN=/path/to/nginx-1.26.3/objs/nginx SQUID=1 tools/compare/run.sh
```

`run.sh` raises the open-file limit to 65,536, builds the binaries, starts the sinks, the engine, NGINX (when `NGINX_BIN` names its binary) and Squid (when `SQUID=1`, through `sudo -n`), probes each proxy once with a half-close run, then runs `ROUNDS` (default 2) framed rounds of direct, engine, NGINX and Squid, 60 seconds apart.

Each proxy ran alone, with 60 seconds between runs so that `TIME_WAIT` sockets drained. The direct, engine and NGINX runs alternated over two rounds; Squid's two rounds ran afterwards, because its first attempt ran unprivileged and its workers could not create their coordination sockets under `/run/squid`.

### Results

Each cell is the mean of two runs.

| | Direct | Engine | NGINX 1.26.3 | Squid 5.5 |
|---|---|---|---|---|
| (a) median / p99 | 28.4 / 61.8 us | 79.5 / 121.7 us | 63.8 / 104.6 us | 115.0 / 191.9 us |
| (b) 1 GiB, one tunnel | 11.78 GiB/s | 4.78 GiB/s | 6.89 GiB/s | 4.91 GiB/s |
| (c) 256 x 16 MiB | 5.19 GiB/s | 3.14 GiB/s | 3.77 GiB/s | 2.42 GiB/s |
| (d) tunnels per second | 105,961 | 39,022 | 51,666 | 36,994 |
| (d) median / p99 | 552 / 1,137 us | 1,606 / 2,645 us | 1,146 / 2,864 us | 1,609 / 4,223 us |

The two runs of each cell:

| | Direct | Engine | NGINX | Squid |
|---|---|---|---|---|
| (a) median, us | 22.9, 33.9 | 79.0, 79.9 | 63.2, 64.3 | 118.7, 111.3 |
| (a) p99, us | 56.3, 67.3 | 115.0, 128.3 | 104.9, 104.2 | 207.9, 175.9 |
| (b) GiB/s | 12.41, 11.14 | 4.58, 4.97 | 6.81, 6.97 | 4.69, 5.12 |
| (c) GiB/s | 6.48, 3.89 | 2.89, 3.38 | 3.36, 4.17 | 2.40, 2.44 |
| (d) tunnels/s | 104,288, 107,634 | 39,740, 38,304 | 50,670, 52,662 | 31,677, 42,310 |
| (d) median, us | 568.0, 536.6 | 1,572.4, 1,639.1 | 1,173.8, 1,118.1 | 1,866.8, 1,350.8 |
| (d) p99, us | 1,074.7, 1,199.6 | 2,625.3, 2,664.0 | 2,810.2, 2,916.9 | 4,538.7, 3,907.7 |

NGINX leads the engine on every case. The engine leads Squid on latency and on 256 concurrent tunnels, and is level with it on one tunnel and on tunnel rate. Two runs is a small sample, and the load generator shares four vCPUs with the proxy it measures, so read the differences between proxies, not the absolute numbers. As on macOS, (c) varies most between runs.

Half-close, one exchange per proxy through the unframed sink: the engine completed it (median 77.0 us over 1,000 tunnels); NGINX and Squid each closed the tunnel before the sink's answer arrived.

### In-process benchmark on the same host

`cargo bench --bench connect`, three runs:

| | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| (a) tunnel minus direct: medians | 42 us | 64 us | 53 us |
| (b) 1 GiB, one tunnel | 5.95 GiB/s | 4.07 GiB/s | 5.69 GiB/s |
| (c) 256 x 16 MiB | failed | failed | 1.36 s (2.95 GiB/s) |

Runs 1 and 2 ran under the host's default open-file limit of 1,024. The benchmark holds about four descriptors per tunnel in one process (client, both engine legs, the sink), so 256 tunnels exhaust it, and the engine answered the failed upstream connects with `502`. Run 3 ran under `ulimit -n 8192`. A deployment holding many tunnels needs the same: set the service's open-file limit (for example `LimitNOFILE=` under systemd) to cover two descriptors per tunnel plus headroom.
