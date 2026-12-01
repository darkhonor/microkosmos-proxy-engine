//! Argument parsing for the three binaries; `args` excludes the program name.

use std::io;
use std::net::SocketAddr;

use crate::load::Exchange;
use crate::sink::Mode;

/// `xb-sink [listen] [halfclose|framed]`.
pub const SINK_USAGE: &str = "usage: xb-sink [listen] [halfclose|framed]";
/// `xb-engine [listen]`.
pub const ENGINE_USAGE: &str = "usage: xb-engine [listen]";
/// `xb-load [--framed] <origin> [proxy]`.
pub const LOAD_USAGE: &str = "usage: xb-load [--framed] <origin> [proxy]";

/// What `xb-load` was asked to run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Load {
    /// The exchange every case uses.
    pub exchange: Exchange,
    /// The sink.
    pub origin: SocketAddr,
    /// The proxy, or `None` to run direct.
    pub proxy: Option<SocketAddr>,
}

/// Parses `xb-sink`'s arguments: the listen address (default `127.0.0.1:9000`) and the mode.
pub fn sink(args: impl IntoIterator<Item = String>) -> io::Result<(String, Mode)> {
    let mut args = args.into_iter();
    let listen = args.next().unwrap_or_else(|| "127.0.0.1:9000".to_owned());
    let mode = match args.next().as_deref() {
        None | Some("halfclose") => Mode::HalfClose,
        Some("framed") => Mode::Framed,
        Some(_) => return Err(usage(SINK_USAGE)),
    };
    end(args, SINK_USAGE)?;
    Ok((listen, mode))
}

/// Parses `xb-engine`'s arguments: the listen address (default `127.0.0.1:3128`).
pub fn engine(args: impl IntoIterator<Item = String>) -> io::Result<String> {
    let mut args = args.into_iter();
    let listen = args.next().unwrap_or_else(|| "127.0.0.1:3128".to_owned());
    end(args, ENGINE_USAGE)?;
    Ok(listen)
}

/// Parses `xb-load`'s arguments.
pub fn load(args: impl IntoIterator<Item = String>) -> io::Result<Load> {
    let mut args = args.into_iter().peekable();
    let exchange = match args.next_if(|a| a == "--framed") {
        Some(_) => Exchange::Framed,
        None => Exchange::HalfClose,
    };
    let origin = address(args.next().ok_or_else(|| usage(LOAD_USAGE))?)?;
    let proxy = args.next().map(address).transpose()?;
    end(args, LOAD_USAGE)?;
    Ok(Load {
        exchange,
        origin,
        proxy,
    })
}

fn address(arg: String) -> io::Result<SocketAddr> {
    arg.parse()
        .map_err(|e| usage(&format!("{arg}: {e}\n{LOAD_USAGE}")))
}

fn end(mut args: impl Iterator<Item = String>, text: &str) -> io::Result<()> {
    match args.next() {
        None => Ok(()),
        Some(_) => Err(usage(text)),
    }
}

fn usage(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, text)
}

#[cfg(test)]
mod tests;
