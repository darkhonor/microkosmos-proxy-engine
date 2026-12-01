//! `xb-engine [listen]`: the engine with `benches/connect.rs`'s seams and `Bounds`.

use std::io;

use microkosmos_proxy_engine::TcpAcceptor;
use microkosmos_proxy_engine_compare::{cli, engine};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> io::Result<()> {
    let listen = cli::engine(std::env::args().skip(1))?;
    let engine = engine::bench_engine()?;
    let listener = TcpListener::bind(&listen).await?;
    eprintln!("engine on {}", listener.local_addr()?);
    engine.serve(TcpAcceptor::new(listener, None)).await
}
