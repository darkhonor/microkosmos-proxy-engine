use microkosmos_proxy_engine::TcpAcceptor;
use tokio::net::TcpListener;

use super::*;
use crate::fakes;
use crate::fakes::Counts;
use crate::sink::{self, Mode};

fn small() -> Scale {
    Scale {
        warmup: 2,
        sequential: 20,
        bulk_bytes: 4 * MIB,
        concurrent: 8,
        each_bytes: MIB,
        open_at_once: 4,
        workers: 4,
        per_worker: 10,
        case_timeout: Duration::from_secs(10),
    }
}

async fn counted_sink(mode: Mode) -> (SocketAddr, Counts) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let counts = Counts::default();
    tokio::spawn(sink::serve_with(listener, mode, counts.clone()));
    (addr, counts)
}

async fn engine() -> SocketAddr {
    let engine = crate::engine::bench_engine().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { engine.serve(TcpAcceptor::new(listener, None)).await });
    addr
}

fn mode(exchange: Exchange) -> Mode {
    match exchange {
        Exchange::HalfClose => Mode::HalfClose,
        Exchange::Framed => Mode::Framed,
    }
}

fn assert_complete(report: &Report, counts: &Counts, exchange: Exchange, scale: &Scale) {
    let one_byte = scale.warmup + scale.sequential;
    let workers = scale.workers * scale.per_worker;
    // The sink's own counts are the proof that every case did all its work: every tunnel answered,
    // and exactly the configured payload (plus one length per framed tunnel) arrived.
    let frame = usize::from(exchange == Exchange::Framed) * 8;
    let tunnels = one_byte + 1 + scale.concurrent + workers;
    let payload = one_byte + scale.bulk_bytes + scale.concurrent_bytes() + workers;
    assert_eq!(counts.bytes(), (payload + tunnels * frame) as u64);
    assert_eq!(counts.answers(), tunnels as u64);
    for figure in [
        report.a_median_us,
        report.a_p99_us,
        report.b_gib_s,
        report.c_gib_s,
        report.d_tunnels_s,
        report.d_median_us,
        report.d_p99_us,
    ] {
        assert!(figure.is_finite() && figure > 0.0, "{report:?}");
    }
    assert!(report.a_median_us <= report.a_p99_us, "{report:?}");
    assert!(report.d_median_us <= report.d_p99_us, "{report:?}");
}

async fn completes(proxy: bool, exchange: Exchange) {
    let scale = small();
    let (origin, counts) = counted_sink(mode(exchange)).await;
    let proxy = if proxy { Some(engine().await) } else { None };
    let report = run(origin, proxy, exchange, &scale).await.unwrap();
    let target = proxy.map_or("direct".to_owned(), |p| p.to_string());
    let suffix = match exchange {
        Exchange::HalfClose => "halfclose",
        Exchange::Framed => "framed",
    };
    assert_eq!(report.label, format!("{target}/{suffix}"));
    assert_complete(&report, &counts, exchange, &scale);
}

#[tokio::test]
async fn direct_half_close_completes_every_case() {
    completes(false, Exchange::HalfClose).await;
}

#[tokio::test]
async fn direct_framed_completes_every_case() {
    completes(false, Exchange::Framed).await;
}

#[tokio::test]
async fn engine_half_close_completes_every_case() {
    completes(true, Exchange::HalfClose).await;
}

#[tokio::test]
async fn engine_framed_completes_every_case() {
    completes(true, Exchange::Framed).await;
}

#[tokio::test]
async fn the_shipped_sink_serves_a_full_run() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    tokio::spawn(sink::serve(listener, Mode::Framed));
    let proxy = engine().await;
    let report = run(origin, Some(proxy), Exchange::Framed, &small())
        .await
        .unwrap();
    assert!(report.d_tunnels_s.is_finite() && report.d_tunnels_s > 0.0);
}

#[tokio::test]
async fn a_proxy_that_drops_half_closed_tunnels_fails_half_close() {
    let (origin, _) = counted_sink(Mode::HalfClose).await;
    let proxy = fakes::half_close_dropping().await;
    let e = run(origin, Some(proxy), Exchange::HalfClose, &small())
        .await
        .unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
    assert!(
        e.to_string()
            .contains("tunnel closed before the origin answered"),
        "{e}"
    );
    assert!(e.to_string().contains("case (a)"), "{e}");
}

#[tokio::test]
async fn a_proxy_that_drops_half_closed_tunnels_passes_framed() {
    let (origin, counts) = counted_sink(Mode::Framed).await;
    let proxy = fakes::half_close_dropping().await;
    let scale = small();
    let report = run(origin, Some(proxy), Exchange::Framed, &scale)
        .await
        .unwrap();
    assert_complete(&report, &counts, Exchange::Framed, &scale);
}

#[tokio::test]
async fn a_refusal_names_the_status_line() {
    let (origin, _) = counted_sink(Mode::Framed).await;
    let proxy = fakes::refusing().await;
    let e = run(origin, Some(proxy), Exchange::Framed, &small())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("HTTP/1.1 403 Forbidden"), "{e}");
    assert!(!e.to_string().contains("Content-Length"), "{e}");
}

#[tokio::test]
async fn a_reply_cut_short_names_what_arrived() {
    let (origin, _) = counted_sink(Mode::Framed).await;
    let proxy = fakes::truncating().await;
    let e = run(origin, Some(proxy), Exchange::Framed, &small())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("HTTP/1.1 200 Conn"), "{e}");
    assert!(e.to_string().contains("case (a)"), "{e}");
}

#[tokio::test]
async fn an_unreachable_proxy_names_the_case() {
    let (origin, _) = counted_sink(Mode::Framed).await;
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = closed.local_addr().unwrap();
    drop(closed);
    let e = run(origin, Some(proxy), Exchange::Framed, &small())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("case (a)"), "{e}");
    assert!(e.to_string().contains(&proxy.to_string()), "{e}");
}

#[tokio::test]
async fn a_silent_proxy_fails_case_a_by_its_watchdog() {
    let (origin, _) = counted_sink(Mode::Framed).await;
    let proxy = fakes::silent().await;
    let scale = Scale {
        case_timeout: Duration::from_millis(200),
        ..small()
    };
    let t = Instant::now();
    let e = run(origin, Some(proxy), Exchange::Framed, &scale)
        .await
        .unwrap_err();
    assert!(t.elapsed() < Duration::from_secs(5));
    assert!(t.elapsed() >= Duration::from_millis(200));
    assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    assert!(e.to_string().contains("case (a)"), "{e}");
}

#[tokio::test]
async fn every_case_has_its_own_watchdog() {
    let (origin, counts) = counted_sink(Mode::HalfClose).await;
    for (scale, case) in [
        (
            Scale {
                bulk_bytes: 1 << 36,
                ..small()
            },
            "case (b)",
        ),
        (
            Scale {
                each_bytes: 1 << 36,
                ..small()
            },
            "case (c)",
        ),
    ] {
        let scale = Scale {
            case_timeout: Duration::from_millis(300),
            ..scale
        };
        let e = run(origin, None, Exchange::HalfClose, &scale)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(e.to_string().contains(case), "{e}");
        stops_sending(&counts).await;
    }
}

async fn stops_sending(counts: &Counts) {
    tokio::time::sleep(Duration::from_millis(100)).await;
    let settled = counts.bytes();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(counts.bytes(), settled, "the case's tasks outlived it");
}

#[tokio::test]
async fn case_d_has_a_watchdog_that_ends_its_workers() {
    let (origin, _) = counted_sink(Mode::HalfClose).await;
    let scale = Scale {
        case_timeout: Duration::from_millis(300),
        ..small()
    };
    let before_d = scale.warmup + scale.sequential + 1 + scale.concurrent;
    let (proxy, closed) = fakes::stalling_after(before_d).await;
    let e = run(origin, Some(proxy), Exchange::HalfClose, &scale)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    assert!(e.to_string().contains("case (d)"), "{e}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        closed.load(std::sync::atomic::Ordering::SeqCst),
        scale.workers
    );
}

#[tokio::test]
async fn a_scale_with_nothing_to_measure_is_refused() {
    let (origin, counts) = counted_sink(Mode::Framed).await;
    let zero = [
        Scale {
            sequential: 0,
            ..small()
        },
        Scale {
            bulk_bytes: 0,
            ..small()
        },
        Scale {
            concurrent: 0,
            ..small()
        },
        Scale {
            each_bytes: 0,
            ..small()
        },
        Scale {
            open_at_once: 0,
            ..small()
        },
        Scale {
            workers: 0,
            ..small()
        },
        Scale {
            per_worker: 0,
            ..small()
        },
        Scale {
            case_timeout: Duration::ZERO,
            ..small()
        },
        Scale {
            workers: usize::MAX,
            per_worker: 2,
            ..small()
        },
        Scale {
            concurrent: 2,
            each_bytes: usize::MAX,
            ..small()
        },
    ];
    for scale in zero {
        let e = run(origin, None, Exchange::Framed, &scale)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{scale:?}");
    }
    assert_eq!(counts.bytes(), 0);
}

#[tokio::test]
async fn a_scale_without_warmup_runs() {
    let (origin, counts) = counted_sink(Mode::Framed).await;
    let scale = Scale {
        warmup: 0,
        ..small()
    };
    let report = run(origin, None, Exchange::Framed, &scale).await.unwrap();
    assert_complete(&report, &counts, Exchange::Framed, &scale);
}

#[test]
fn full_scale_is_the_recorded_one() {
    let s = Scale::full();
    assert_eq!(
        (
            s.warmup,
            s.sequential,
            s.bulk_bytes,
            s.concurrent,
            s.each_bytes,
            s.open_at_once,
            s.workers,
            s.per_worker,
            s.case_timeout
        ),
        (
            200,
            1000,
            1 << 30,
            256,
            16 << 20,
            32,
            64,
            200,
            Duration::from_secs(900)
        )
    );
}

#[test]
fn report_prints_the_result_lines() {
    let report = Report {
        label: "127.0.0.1:3129/framed".to_owned(),
        a_median_us: 63.84,
        a_p99_us: 104.65,
        b_gib_s: 6.894,
        c_gib_s: 3.775,
        d_tunnels_s: 51666.4,
        d_median_us: 1146.04,
        d_p99_us: 2864.06,
    };
    assert_eq!(
        report.to_string(),
        "RESULT 127.0.0.1:3129/framed a_median_us=63.8 a_p99_us=104.7\n\
         RESULT 127.0.0.1:3129/framed b_gib_s=6.89\n\
         RESULT 127.0.0.1:3129/framed c_gib_s=3.77\n\
         RESULT 127.0.0.1:3129/framed d_tunnels_s=51666 d_median_us=1146.0 d_p99_us=2864.1\n"
    );
}

fn micros(v: &[u64]) -> Vec<Duration> {
    v.iter().map(|&n| Duration::from_micros(n)).collect()
}

#[test]
fn pct_of_one_is_that_one() {
    let v = micros(&[7]);
    assert_eq!(pct(&v, 0.5), Duration::from_micros(7));
    assert_eq!(pct(&v, 0.99), Duration::from_micros(7));
}

#[test]
fn pct_of_a_hundred_takes_the_ceiling_rank() {
    let v = micros(&(1..=100).collect::<Vec<_>>());
    assert_eq!(pct(&v, 0.5), Duration::from_micros(50));
    assert_eq!(pct(&v, 0.99), Duration::from_micros(99));
    assert_eq!(pct(&v, 1.0), Duration::from_micros(100));
    assert_eq!(pct(&v, 0.0), Duration::from_micros(1));
}

#[test]
fn pct_of_a_thousand_matches_the_recorded_runs() {
    let v = micros(&(1..=1000).collect::<Vec<_>>());
    assert_eq!(pct(&v, 0.5), Duration::from_micros(500));
    assert_eq!(pct(&v, 0.99), Duration::from_micros(990));
    let odd = micros(&[1, 2, 3]);
    assert_eq!(pct(&odd, 0.5), Duration::from_micros(2));
}

#[test]
fn pct_of_nothing_is_zero() {
    assert_eq!(pct(&[], 0.5), Duration::ZERO);
}

#[test]
fn case_c_moves_every_tunnel_s_bytes() {
    assert_eq!(small().concurrent_bytes(), 8 << 20);
    assert_eq!(Scale::full().concurrent_bytes(), 4 << 30);
}

#[test]
fn the_bulk_write_is_64_kib() {
    assert_eq!(CHUNK, 65536);
}

#[test]
fn microseconds_and_rates() {
    assert_eq!(super::us(Duration::from_micros(250)), 250.0);
    assert_eq!(super::us(Duration::from_nanos(1500)), 1.5);
    assert_eq!(per_s(12800, Duration::from_millis(250)), 51200.0);
    assert_eq!(per_s(3, Duration::from_secs(2)), 1.5);
}

#[test]
fn throughput_is_gib_over_seconds() {
    assert_eq!(gib_per_s(1 << 30, Duration::from_secs(1)), 1.0);
    assert_eq!(gib_per_s(1 << 32, Duration::from_millis(500)), 8.0);
    assert_eq!(gib_per_s(1 << 29, Duration::from_secs(2)), 0.25);
}

fn head_of(len: usize, ended: bool) -> Vec<u8> {
    let start = b"HTTP/1.1 200 OK\r\nX: ";
    let end: &[u8] = if ended { b"\r\n\r\n" } else { b"" };
    let mut head = start.to_vec();
    head.resize(len - end.len(), b'a');
    head.extend_from_slice(end);
    assert_eq!(head.len(), len);
    head
}

async fn open_through(reply: Vec<u8>) -> io::Result<TcpStream> {
    let (origin, _) = counted_sink(Mode::Framed).await;
    let proxy = fakes::replying(reply).await;
    open(Target {
        origin,
        proxy: Some(proxy),
        exchange: Exchange::Framed,
    })
    .await
}

#[tokio::test]
async fn a_reply_head_of_16_kib_opens_the_tunnel() {
    open_through(head_of(16 * 1024, true)).await.unwrap();
}

#[tokio::test]
async fn a_reply_head_past_16_kib_is_refused_naming_the_cap() {
    for head in [head_of(16 * 1024 + 1, true), head_of(64 * 1024, false)] {
        let e = open_through(head).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("16384"), "{e}");
    }
}

fn refused_naming(scale: Scale, field: &str) {
    let e = scale.check().unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{field}");
    assert!(e.to_string().contains(field), "{field}: {e}");
}

#[test]
fn every_sizing_field_is_capped() {
    type Set = fn(&mut Scale, usize);
    let fields: [(&str, usize, Set); 8] = [
        ("warmup", MAX_COUNT, |s, v| s.warmup = v),
        ("sequential", MAX_COUNT, |s, v| s.sequential = v),
        ("concurrent", MAX_COUNT, |s, v| s.concurrent = v),
        ("open_at_once", Semaphore::MAX_PERMITS, |s, v| {
            s.open_at_once = v
        }),
        ("workers", MAX_COUNT, |s, v| s.workers = v),
        ("per_worker", MAX_COUNT, |s, v| s.per_worker = v),
        ("bulk_bytes", MAX_BYTES, |s, v| s.bulk_bytes = v),
        ("each_bytes", MAX_BYTES, |s, v| s.each_bytes = v),
    ];
    for (field, cap, set) in fields {
        let mut at_cap = Scale {
            concurrent: 1,
            each_bytes: 1,
            workers: 1,
            per_worker: 1,
            ..small()
        };
        set(&mut at_cap, cap);
        at_cap.check().unwrap();
        for over in [cap + 1, usize::MAX] {
            let mut scale = at_cap.clone();
            set(&mut scale, over);
            refused_naming(scale, field);
        }
    }
}

#[test]
fn case_totals_are_capped() {
    let base = Scale {
        workers: 1 << 10,
        per_worker: 1 << 10,
        ..small()
    };
    base.check().unwrap();
    refused_naming(
        Scale {
            per_worker: (1 << 10) + 1,
            ..base.clone()
        },
        "workers × per_worker",
    );
    let base = Scale {
        concurrent: 1 << 10,
        each_bytes: 1 << 30,
        ..small()
    };
    base.check().unwrap();
    refused_naming(
        Scale {
            each_bytes: (1 << 30) + 1,
            ..base
        },
        "concurrent × each_bytes",
    );
}
