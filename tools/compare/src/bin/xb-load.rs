//! `xb-load [--framed] <origin> [proxy]`: cases (a) to (d) at full scale, as `RESULT` lines.

use std::process::ExitCode;

use microkosmos_proxy_engine_compare::{cli, load};

#[tokio::main]
async fn main() -> ExitCode {
    let report = match cli::load(std::env::args().skip(1)) {
        Ok(a) => load::run(a.origin, a.proxy, a.exchange, &load::Scale::full()).await,
        Err(e) => Err(e),
    };
    match report {
        Ok(report) => {
            print!("{report}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("xb-load: {e}");
            ExitCode::FAILURE
        }
    }
}
