use super::*;

fn args(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn refused<T: std::fmt::Debug>(r: io::Result<T>, usage: &str) {
    let e = r.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    assert!(e.to_string().contains(usage), "{e}");
}

#[test]
fn sink_defaults_to_half_close_on_9000() {
    assert_eq!(
        sink(args(&[])).unwrap(),
        ("127.0.0.1:9000".to_owned(), Mode::HalfClose)
    );
}

#[test]
fn sink_takes_a_listen_address_and_a_mode() {
    assert_eq!(
        sink(args(&["0.0.0.0:1"])).unwrap(),
        ("0.0.0.0:1".to_owned(), Mode::HalfClose)
    );
    assert_eq!(
        sink(args(&["127.0.0.1:9001", "framed"])).unwrap(),
        ("127.0.0.1:9001".to_owned(), Mode::Framed)
    );
    assert_eq!(
        sink(args(&["127.0.0.1:9001", "halfclose"])).unwrap(),
        ("127.0.0.1:9001".to_owned(), Mode::HalfClose)
    );
}

#[test]
fn sink_refuses_an_unknown_mode_or_extra_arguments() {
    refused(sink(args(&["127.0.0.1:9001", "frame"])), SINK_USAGE);
    refused(sink(args(&["127.0.0.1:9001", "framed", "x"])), SINK_USAGE);
}

#[test]
fn engine_defaults_to_3128() {
    assert_eq!(engine(args(&[])).unwrap(), "127.0.0.1:3128");
    assert_eq!(engine(args(&["127.0.0.1:3131"])).unwrap(), "127.0.0.1:3131");
    refused(engine(args(&["127.0.0.1:3131", "x"])), ENGINE_USAGE);
}

#[test]
fn load_takes_origin_then_proxy() {
    assert_eq!(
        load(args(&["127.0.0.1:9000"])).unwrap(),
        Load {
            exchange: Exchange::HalfClose,
            origin: addr("127.0.0.1:9000"),
            proxy: None
        }
    );
    assert_eq!(
        load(args(&["--framed", "127.0.0.1:9001", "127.0.0.1:3128"])).unwrap(),
        Load {
            exchange: Exchange::Framed,
            origin: addr("127.0.0.1:9001"),
            proxy: Some(addr("127.0.0.1:3128"))
        }
    );
}

#[test]
fn load_refuses_what_it_cannot_run() {
    refused(load(args(&[])), LOAD_USAGE);
    refused(load(args(&["--framed"])), LOAD_USAGE);
    refused(load(args(&["sink:9000"])), LOAD_USAGE);
    refused(load(args(&["127.0.0.1:9000", "proxy"])), LOAD_USAGE);
    refused(load(args(&["127.0.0.1:9000", "--framed"])), LOAD_USAGE);
    refused(
        load(args(&["127.0.0.1:9000", "127.0.0.1:3128", "x"])),
        LOAD_USAGE,
    );
}

#[test]
fn a_bad_address_is_named() {
    let e = load(args(&["sink:9000"])).unwrap_err();
    assert!(e.to_string().contains("sink:9000"), "{e}");
}
