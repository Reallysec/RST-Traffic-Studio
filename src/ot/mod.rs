//! OT / ICS modality: instead of shipping a log line, RST becomes a live
//! protocol endpoint whose internal state (registers / points) drifts over a
//! tick loop, so an OT-aware SIEM or a protocol client sees realistic,
//! slowly-moving process values with occasional anomalies.
//!
//! Each protocol implements its own listener + tick loop (they own an async
//! server), sharing the [`OtOpts`] cadence and the drift model. dev/lab-only:
//! bind only on networks you control.

pub mod dnp3;
pub mod iec104;
pub mod modbus;
pub mod opcua;
pub mod tui;

use anyhow::Result;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A protocol-independent view of an endpoint's live process state, published
/// by the drift task each tick and rendered by [`tui`]. Binary points are 0/1.
#[derive(Clone, Default)]
pub struct OtSnapshot {
    pub tick: u64,
    /// (point / register name, current value).
    pub rows: Vec<(String, f64)>,
}

/// Snapshot slot shared between a serving endpoint's drift task and the TUI.
pub type Shared = Arc<Mutex<OtSnapshot>>;

/// Race an endpoint's run-future against the live TUI panel (when `tui`), so
/// pressing `q` ends both. Without `tui`, just await the endpoint. Callers pass
/// a non-terminating `server` in TUI mode (duration is ignored there — quit
/// with `q`). Call inside the endpoint's Tokio runtime.
pub async fn serve_with_optional_tui<F>(
    server: F,
    tui: bool,
    shared: Shared,
    title: &str,
    endpoint: &str,
) -> Result<()>
where
    F: std::future::Future<Output = Result<()>>,
{
    if !tui {
        return server.await;
    }
    let (title, endpoint) = (title.to_string(), endpoint.to_string());
    let panel = tokio::task::spawn_blocking(move || tui::run(shared, &title, &endpoint));
    tokio::select! {
        r = server => r?,        // endpoint stopped on its own (shouldn't in tui mode)
        r = panel => r??,        // user pressed q — dropping `server` cancels it
    }
    Ok(())
}

/// Which OT protocol endpoint to stand up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum OtProtocol {
    /// Modbus TCP slave with drifting holding/input registers.
    Modbus,
    /// DNP3 TCP outstation with drifting analog/binary points.
    Dnp3,
    /// OPC-UA server with drifting process-variable nodes.
    OpcUa,
    /// IEC 60870-5-104 server with drifting spontaneous measured values.
    Iec104,
}

impl OtProtocol {
    /// Default listen port per protocol.
    pub fn default_port(self) -> u16 {
        match self {
            OtProtocol::Modbus => 502,
            OtProtocol::Dnp3 => 20000,
            OtProtocol::OpcUa => 4840,
            OtProtocol::Iec104 => 2404,
        }
    }
}

/// Shared cadence/config for any OT endpoint.
pub struct OtOpts {
    /// Real seconds between state updates.
    pub tick: Duration,
    /// Stop after this long; `None` runs until Ctrl-C.
    pub duration: Option<Duration>,
    /// RNG seed (deterministic drift).
    pub seed: u64,
    /// Print a register snapshot each tick.
    pub verbose: bool,
    /// Show the live ratatui panel instead of plain/verbose output.
    pub tui: bool,
}

/// Dispatch the `ot` subcommand to the chosen protocol endpoint.
pub fn run(proto: OtProtocol, bind: &str, port: Option<u16>, opts: &OtOpts) -> Result<()> {
    let port = port.unwrap_or_else(|| proto.default_port());
    match proto {
        OtProtocol::Modbus => modbus::serve(bind, port, opts),
        OtProtocol::Dnp3 => dnp3::serve(bind, port, opts),
        OtProtocol::OpcUa => opcua::serve(bind, port, opts),
        OtProtocol::Iec104 => iec104::serve(bind, port, opts),
    }
}
