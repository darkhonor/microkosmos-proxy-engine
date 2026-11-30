//! `xb-sink [listen] [halfclose|framed]`: the sink origin.

use std::io;

use microkosmos_proxy_engine_compare::{cli, sink};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> io::Result<()> {
    let (listen, mode) = cli::sink(std::env::args().skip(1))?;
    let listener = TcpListener::bind(&listen).await?;
    eprintln!("sink on {}", listener.local_addr()?);
    sink::serve(listener, mode).await
}
