//! OPC-UA server (roadmap P3-⑫): exposes a handful of process-variable nodes
//! whose values drift on every tick with occasional anomalies, just like the
//! Modbus pilot. An OPC-UA client (UaExpert, the `opcua`/`async-opcua` client
//! sample, a SIEM's OPC-UA DSM) can browse/read/subscribe and see live,
//! moving process data.
//!
//! device_info: models a Kamstrup 382 electricity meter — register numbers
//! and quantities (voltage p1/p2/p3 = registers 1054/1055/1056, current p1-p3 =
//! 1076-1078, active power p1-p3 = 1080-1082, energy A+/A- = 1/2) ported from mushorg/
//! conpot's `conpot/templates/kamstrup_382/kamstrup_meter.xml` (GPLv2-or-
//! later; see `licenses/conpot-GPL-2.0.txt`). Conpot exposes these over its
//! own Kamstrup serial protocol; we carry the register set onto OPC-UA nodes
//! under `Plant/<name>`, named for the register they mirror.
//!
//! ponytail: 3-phase voltage, current and active power plus the two energy
//! totals (registers 1/2, kWh) are modelled -- 14 of the meter's ~30
//! registers. Energy totals do a bounded random walk, not a monotonic
//! counter. Anonymous-only, SecurityPolicy::None -- no certs needed. Upgrade
//! path: remaining registers (reactive power, tariffs, serial/clock), a
//! monotonic energy integral, and signed/encrypted endpoints once a scenario
//! needs them. See docs/ROADMAP.md P3.

use super::OtOpts;
use anyhow::Result;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

/// A drifting process-variable channel with a nominal value and safe bounds.
pub(crate) struct Channel {
    name: &'static str,
    value: f64,
    lo: f64,
    hi: f64,
    /// Max +/- random-walk step per tick.
    jitter: f64,
}

impl Channel {
    fn new(name: &'static str, nominal: f64, lo: f64, hi: f64, jitter: f64) -> Self {
        Channel { name, value: nominal, lo, hi, jitter }
    }

    /// One drift step: bounded random walk, with a rare larger anomaly spike.
    fn step(&mut self, rng: &mut StdRng) {
        let mut delta = rng.gen_range(-self.jitter..=self.jitter);
        // ponytail: ~3% chance of an anomaly excursion (attack/fault signature).
        if rng.gen_bool(0.03) {
            delta += rng.gen_range(-self.jitter * 8.0..=self.jitter * 8.0);
        }
        self.value = (self.value + delta).clamp(self.lo, self.hi);
    }
}

/// The simulated process: a handful of read-only sensor variables exposed as
/// OPC-UA nodes under `Plant/<name>`.
pub struct Plant {
    pub channels: Vec<Channel>,
    rng: StdRng,
    pub tick: u64,
}

impl Plant {
    pub fn new(seed: u64) -> Self {
        Plant {
            channels: vec![
                Channel::new("Voltage_P1_reg1054", 230.0, 220.0, 240.0, 0.3),
                Channel::new("Voltage_P2_reg1055", 231.0, 220.0, 240.0, 0.3),
                Channel::new("Voltage_P3_reg1056", 229.0, 220.0, 240.0, 0.3),
                Channel::new("Current_P1_reg1076", 16.0, 0.0, 80.0, 0.5),
                Channel::new("Current_P2_reg1077", 12.0, 0.0, 80.0, 0.5),
                Channel::new("Current_P3_reg1078", 5.0, 0.0, 80.0, 0.5),
                Channel::new("ActivePower_P1_reg1080", 3500.0, 0.0, 15000.0, 50.0),
                Channel::new("ActivePower_P2_reg1081", 2800.0, 0.0, 15000.0, 50.0),
                Channel::new("ActivePower_P3_reg1082", 900.0, 0.0, 15000.0, 50.0),
                Channel::new("Energy_AplusTotal_kWh_reg1", 12000.0, 0.0, 99999999.0, 1.0),
                Channel::new("Energy_AminusTotal_kWh_reg2", 300.0, 0.0, 99999999.0, 0.2),
            ],
            rng: StdRng::seed_from_u64(seed),
            tick: 0,
        }
    }

    /// Advance the process one tick.
    pub fn step(&mut self) {
        for c in &mut self.channels {
            c.step(&mut self.rng);
        }
        self.tick += 1;
    }

    #[cfg(test)]
    pub fn values(&self) -> Vec<f64> {
        self.channels.iter().map(|c| c.value).collect()
    }

    /// One-line snapshot for `--verbose`.
    pub fn snapshot_line(&self) -> String {
        let parts: Vec<String> =
            self.channels.iter().map(|c| format!("{}={:.2}", c.name, c.value)).collect();
        format!("tick {:>5}  {}", self.tick, parts.join(" "))
    }

    /// Protocol-independent snapshot for the TUI panel.
    pub fn snapshot(&self) -> super::OtSnapshot {
        super::OtSnapshot {
            tick: self.tick,
            rows: self.channels.iter().map(|c| (c.name.to_string(), c.value)).collect(),
        }
    }
}

/// Stand up the OPC-UA server and run the drift tick loop until `duration`
/// (or Ctrl-C). A background task steps the process and writes the new
/// values into the address space; clients reading/subscribing to the nodes
/// see the live values.
pub fn serve(bind: &str, port: u16, opts: &OtOpts) -> Result<()> {
    use opcua::server::address_space::{Variable, VariableBuilder};
    use opcua::server::diagnostics::NamespaceMetadata;
    use opcua::server::node_manager::memory::{simple_node_manager, SimpleNodeManager};
    use opcua::server::ServerBuilder;
    use opcua::types::{DataTypeId, NodeId, NumericRange, ObjectId};
    use std::sync::{Arc, Mutex};

    let ns_uri = "urn:rst-traffic:opcua";
    let plant = Arc::new(Mutex::new(Plant::new(opts.seed)));
    let shared: super::Shared = Arc::new(Mutex::new(super::OtSnapshot::default()));

    // Everything below needs an active Tokio reactor (the node manager's
    // sampler spawns a timer on build), so build + run inside rt.block_on,
    // same as modbus.rs.
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async move {
        let (server, handle) = ServerBuilder::new_anonymous("RST Traffic Studio OPC-UA")
            .application_uri("urn:rst-traffic:opcua:app")
            .product_uri("urn:rst-traffic:opcua:product")
            .host(bind)
            .port(port)
            .with_node_manager(simple_node_manager(
                NamespaceMetadata { namespace_uri: ns_uri.to_owned(), ..Default::default() },
                "rst-plant",
            ))
            .build()
            .map_err(anyhow::Error::msg)?;

        // Populate the address space: a "Plant" folder under Objects, with
        // one variable node per channel.
        let ns =
            handle.get_namespace_index(ns_uri).expect("namespace registered by node manager");
        let node_manager =
            handle.node_managers().get_of_type::<SimpleNodeManager>().expect("simple node manager");
        let address_space = node_manager.address_space().clone();
        let mut node_ids = Vec::new();
        {
            let mut aspace = address_space.write();
            let folder_id = NodeId::new(ns, "Plant");
            aspace.add_folder(&folder_id, "Plant", "Plant", &ObjectId::ObjectsFolder.into());
            let p = plant.lock().unwrap();
            let vars: Vec<Variable> = p
                .channels
                .iter()
                .map(|c| {
                    let id = NodeId::new(ns, format!("Plant/{}", c.name));
                    node_ids.push(id.clone());
                    VariableBuilder::new(&id, c.name, c.name)
                        .data_type(DataTypeId::Double)
                        .value(c.value)
                        .build()
                })
                .collect();
            aspace.add_variables(vars, &folder_id);
        }

        println!(
            "ot opc-ua: listening on opc.tcp://{bind}:{port}/ (ns={ns} \"Plant/*\"), tick={:?}, anonymous, SecurityPolicy::None — dev/lab-only",
            opts.tick
        );

        // Drift task: advance the process every tick and write values into
        // the address space so reads/subscriptions see live data.
        // TUI mode is interactive (quit with q), so it ignores --duration.
        let (tick, verbose, tui) = (opts.tick, opts.verbose, opts.tui);
        let duration = if tui { None } else { opts.duration };
        let sh = shared.clone();
        let tick_handle = handle.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(tick);
            let deadline = duration.map(|d| tokio::time::Instant::now() + d);
            loop {
                iv.tick().await;
                if let Some(dl) = deadline {
                    if tokio::time::Instant::now() >= dl {
                        tick_handle.cancel();
                        break;
                    }
                }
                let mut p = plant.lock().unwrap();
                p.step();
                *sh.lock().unwrap() = p.snapshot();
                if verbose && !tui {
                    println!("{}", p.snapshot_line());
                }
                let mut aspace = address_space.write();
                for (id, c) in node_ids.iter().zip(p.channels.iter()) {
                    if let Some(node) = aspace.find_mut(id) {
                        if let opcua::server::address_space::NodeType::Variable(v) = node {
                            let _ = v.set_value(&NumericRange::None, c.value);
                        }
                    }
                }
            }
        });

        let run = async { server.run().await.map_err(anyhow::Error::msg) };
        let endpoint = format!("opc.tcp://{bind}:{port}/");
        super::serve_with_optional_tui(run, tui, shared, "OPC-UA", &endpoint).await
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drift_is_bounded() {
        let mut p = Plant::new(7);
        for _ in 0..5000 {
            p.step();
            for c in &p.channels {
                assert!(c.value >= c.lo && c.value <= c.hi, "{} out of bounds: {}", c.name, c.value);
            }
        }
    }

    #[test]
    fn has_phase_and_energy_channels() {
        let p = Plant::new(1);
        for n in ["Current_P3_reg1078", "ActivePower_P2_reg1081", "Energy_AplusTotal_kWh_reg1", "Energy_AminusTotal_kWh_reg2"] {
            assert!(p.channels.iter().any(|c| c.name == n), "missing {n}");
        }
    }

    #[test]
    fn drift_is_deterministic() {
        let mut a = Plant::new(42);
        let mut b = Plant::new(42);
        for _ in 0..100 {
            a.step();
            b.step();
        }
        assert_eq!(a.values(), b.values());
    }
}
