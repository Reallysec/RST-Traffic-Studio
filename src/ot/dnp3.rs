//! DNP3 outstation (roadmap P3-⑩): exposes a small set of analog/binary
//! points modelling a PLC-controlled process, whose values drift on every
//! tick with occasional anomalies. A DNP3 master (dnp3's own master example,
//! a SIEM's DNP3 DSM) integrity-polls it and sees live, moving process data.
//! Mirrors [`super::modbus`]'s `Plant` shape.
//!
//! device_info: models a Veeder-Root Guardian AST fuel-tank gauge (tanks 1-4),
//! ported from mushorg/conpot's `conpot/templates/guardian_ast/` — point
//! names, units and nominal ranges (volume 1000-9050 gal, height 25-76 in,
//! water 0-10 in, product temp 50-60 F) come from that template's databus
//! defaults and its `guardian_ast_server.py` in-tank inventory report
//! (GPLv2-or-later; see `licenses/conpot-GPL-2.0.txt`). Conpot's own wire
//! protocol for this device is a text-based serial/TCP command set, not
//! DNP3; we carry the device's real point profile onto our DNP3 outstation,
//! as a tank gauge RTU reporting the same points over DNP3 would.
//!
//! The outstation/master link addresses (10 / 1) are OpenPLC_v3's real DNP3
//! defaults (`webserver/dnp3.cfg`: `local_address = 10`,
//! `remote_address = 1`; GPLv3, see `licenses/OpenPLC-GPL-3.0.txt`), so a
//! capture of this traffic matches a real OpenPLC outstation's link layer.
//!
//! ponytail: all 4 tanks are modelled (volume/height/water/temp each) with
//! per-tank high-water and leak alarms plus overfill and high-product
//! alarms (4 x 4 analog, 4 x 4 binary); Conpot only defines the high-water
//! status, the other alarm names follow the Veeder-Root TLS alarm set. Alarms flip at random, not derived
//! from the analog values (e.g. high-water does not track water height).
//! Upgrade path: derive alarms from thresholds, add delivery/inventory
//! reports. See docs/ROADMAP.md P3.

use super::OtOpts;
use anyhow::Result;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

/// A drifting analog sensor channel with a nominal value and safe bounds.
struct AnalogChannel {
    name: &'static str,
    value: f64,
    lo: f64,
    hi: f64,
    /// Max +/- random-walk step per tick.
    jitter: f64,
}

impl AnalogChannel {
    fn new(name: &'static str, nominal: f64, lo: f64, hi: f64, jitter: f64) -> Self {
        AnalogChannel { name, value: nominal, lo, hi, jitter }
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

/// A binary status point that rarely flips (pump running, alarm asserted).
struct BinaryChannel {
    name: &'static str,
    value: bool,
    /// Chance of flipping per tick.
    flip_chance: f64,
}

impl BinaryChannel {
    fn new(name: &'static str, initial: bool, flip_chance: f64) -> Self {
        BinaryChannel { name, value: initial, flip_chance }
    }

    fn step(&mut self, rng: &mut StdRng) {
        if rng.gen_bool(self.flip_chance) {
            self.value = !self.value;
        }
    }
}

/// Per-tank point names: 4 analog then 4 binary (static, so channels keep `&'static str`).
const NAMES: [[&str; 8]; 4] = [
    ["tank1_volume_gal", "tank1_height_in", "tank1_water_in", "tank1_temp_f", "tank1_high_water_alarm", "tank1_leak_alarm", "tank1_overfill_alarm", "tank1_high_product_alarm"],
    ["tank2_volume_gal", "tank2_height_in", "tank2_water_in", "tank2_temp_f", "tank2_high_water_alarm", "tank2_leak_alarm", "tank2_overfill_alarm", "tank2_high_product_alarm"],
    ["tank3_volume_gal", "tank3_height_in", "tank3_water_in", "tank3_temp_f", "tank3_high_water_alarm", "tank3_leak_alarm", "tank3_overfill_alarm", "tank3_high_product_alarm"],
    ["tank4_volume_gal", "tank4_height_in", "tank4_water_in", "tank4_temp_f", "tank4_high_water_alarm", "tank4_leak_alarm", "tank4_overfill_alarm", "tank4_high_product_alarm"],
];

/// The simulated process: analog inputs (sensors) + binary inputs (status).
pub struct Plant {
    analog: Vec<AnalogChannel>,
    binary: Vec<BinaryChannel>,
    rng: StdRng,
    pub tick: u64,
}

impl Plant {
    pub fn new(seed: u64) -> Self {
        Plant {
            // Conpot ranges: volume 1000-9050, height 25-76, water 0-10, temp 50-60.
            analog: (1..=4)
                .flat_map(|t| {
                    [
                        AnalogChannel::new(NAMES[t - 1][0], 5000.0, 1000.0, 9050.0, 8.0),
                        AnalogChannel::new(NAMES[t - 1][1], 50.0, 25.0, 76.0, 0.3),
                        AnalogChannel::new(NAMES[t - 1][2], 1.0, 0.0, 10.0, 0.05),
                        AnalogChannel::new(NAMES[t - 1][3], 55.0, 50.0, 60.0, 0.2),
                    ]
                })
                .collect(),
            binary: (0..4)
                .flat_map(|t| {
                    [
                        BinaryChannel::new(NAMES[t][4], false, 0.01),
                        BinaryChannel::new(NAMES[t][5], false, 0.005),
                        BinaryChannel::new(NAMES[t][6], false, 0.005),
                        BinaryChannel::new(NAMES[t][7], false, 0.005),
                    ]
                })
                .collect(),
            rng: StdRng::seed_from_u64(seed),
            tick: 0,
        }
    }

    /// Advance the process one tick.
    pub fn step(&mut self) {
        for c in &mut self.analog {
            c.step(&mut self.rng);
        }
        for c in &mut self.binary {
            c.step(&mut self.rng);
        }
        self.tick += 1;
    }

    pub fn analog_values(&self) -> Vec<f64> {
        self.analog.iter().map(|c| c.value).collect()
    }

    pub fn binary_values(&self) -> Vec<bool> {
        self.binary.iter().map(|c| c.value).collect()
    }

    /// One-line snapshot for `--verbose`.
    pub fn snapshot_line(&self) -> String {
        let mut parts: Vec<String> =
            self.analog.iter().map(|c| format!("{}={:.1}", c.name, c.value)).collect();
        parts.extend(self.binary.iter().map(|c| format!("{}={}", c.name, c.value)));
        format!("tick {:>5}  {}", self.tick, parts.join(" "))
    }

    /// Protocol-independent snapshot for the TUI panel (binary points as 0/1).
    pub fn snapshot(&self) -> super::OtSnapshot {
        let mut rows: Vec<(String, f64)> =
            self.analog.iter().map(|c| (c.name.to_string(), c.value)).collect();
        rows.extend(
            self.binary.iter().map(|c| (c.name.to_string(), if c.value { 1.0 } else { 0.0 })),
        );
        super::OtSnapshot { tick: self.tick, rows }
    }
}

/// Stand up the DNP3 TCP outstation and run the drift tick loop until
/// `duration` (or Ctrl-C). A background task steps the process and pushes
/// updates into the outstation database every tick.
pub fn serve(bind: &str, port: u16, opts: &OtOpts) -> Result<()> {
    use dnp3::app::measurement::{AnalogInput, BinaryInput, Flags};
    use dnp3::app::NullListener;
    use dnp3::link::{EndpointAddress, LinkErrorMode};
    use dnp3::outstation::database::{
        Add, AnalogInputConfig, BinaryInputConfig, EventBufferConfig, EventClass, Update, UpdateOptions,
    };
    use dnp3::outstation::OutstationConfig;
    use dnp3::tcp::{AddressFilter, Server};
    use std::sync::{Arc, Mutex};

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async move {
        let plant = Arc::new(Mutex::new(Plant::new(opts.seed)));
        let shared: super::Shared = Arc::new(Mutex::new(super::OtSnapshot::default()));

        let mut server = Server::new_tcp_server(LinkErrorMode::Close, format!("{bind}:{port}").parse()?);
        let config = OutstationConfig::new(
            // outstation link address; master link address
            EndpointAddress::try_new(10)?,
            EndpointAddress::try_new(1)?,
            EventBufferConfig::all_types(10),
        );
        let outstation = server.add_outstation(
            config,
            Box::new(NoOpApplication),
            Box::new(NoOpInformation),
            Box::new(NoControls),
            NullListener::create(),
            AddressFilter::Any,
        )?;

        // Seed the database with the initial point values.
        {
            let p = plant.lock().unwrap();
            outstation.transaction(|db| {
                for (i, v) in p.analog_values().into_iter().enumerate() {
                    db.add(i as u16, Some(EventClass::Class1), AnalogInputConfig::default());
                    db.update(
                        i as u16,
                        &AnalogInput::new(v, Flags::ONLINE, now()),
                        UpdateOptions::no_event(),
                    );
                }
                for (i, v) in p.binary_values().into_iter().enumerate() {
                    db.add(i as u16, Some(EventClass::Class1), BinaryInputConfig::default());
                    db.update(
                        i as u16,
                        &BinaryInput::new(v, Flags::ONLINE, now()),
                        UpdateOptions::no_event(),
                    );
                }
            });
        }

        let _server_handle = server.bind().await?;
        println!(
            "ot dnp3: listening on {bind}:{port} (outstation 10, master 1), tick={:?} — dev/lab-only",
            opts.tick
        );

        // Drift task: advance the process every tick and push it into the db.
        let tp = plant.clone();
        let sh = shared.clone();
        let (tick, verbose, tui) = (opts.tick, opts.verbose, opts.tui);
        let os = outstation.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(tick);
            loop {
                iv.tick().await;
                let mut p = tp.lock().unwrap();
                p.step();
                *sh.lock().unwrap() = p.snapshot();
                let (analog, binary) = (p.analog_values(), p.binary_values());
                os.transaction(|db| {
                    for (i, v) in analog.iter().enumerate() {
                        db.update(
                            i as u16,
                            &AnalogInput::new(*v, Flags::ONLINE, now()),
                            UpdateOptions::detect_event(),
                        );
                    }
                    for (i, v) in binary.iter().enumerate() {
                        db.update(
                            i as u16,
                            &BinaryInput::new(*v, Flags::ONLINE, now()),
                            UpdateOptions::detect_event(),
                        );
                    }
                });
                if verbose && !tui {
                    println!("{}", p.snapshot_line());
                }
            }
        });

        // TUI mode is interactive (quit with q), so it ignores --duration.
        let dur = if opts.tui { None } else { opts.duration };
        let run = async {
            match dur {
                Some(d) => tokio::time::sleep(d).await,
                None => std::future::pending::<()>().await,
            }
            anyhow::Ok(())
        };
        let endpoint = format!("dnp3 tcp://{bind}:{port} (outstation 10)");
        super::serve_with_optional_tui(run, opts.tui, shared, "DNP3", &endpoint).await
    })
}

fn now() -> dnp3::app::measurement::Time {
    use dnp3::app::Timestamp;
    let epoch = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    dnp3::app::measurement::Time::Synchronized(Timestamp::new(epoch.as_millis() as u64))
}

/// No custom application behavior (dead-bands/attribute writes not exercised
/// by this simulator).
struct NoOpApplication;
impl dnp3::outstation::OutstationApplication for NoOpApplication {}

/// No custom outstation event logging.
struct NoOpInformation;
impl dnp3::outstation::OutstationInformation for NoOpInformation {}

/// This simulator only exposes read-only points; reject all controls.
struct NoControls;
impl dnp3::outstation::ControlHandler for NoControls {}

macro_rules! reject_control {
    ($group:ty) => {
        impl dnp3::outstation::ControlSupport<$group> for NoControls {
            fn select(
                &mut self,
                _control: $group,
                _index: u16,
                _database: &mut dnp3::outstation::database::DatabaseHandle,
            ) -> dnp3::app::control::CommandStatus {
                dnp3::app::control::CommandStatus::NotSupported
            }

            fn operate(
                &mut self,
                _control: $group,
                _index: u16,
                _op_type: dnp3::outstation::OperateType,
                _database: &mut dnp3::outstation::database::DatabaseHandle,
            ) -> dnp3::app::control::CommandStatus {
                dnp3::app::control::CommandStatus::NotSupported
            }
        }
    };
}

reject_control!(dnp3::app::control::Group12Var1);
reject_control!(dnp3::app::control::Group41Var1);
reject_control!(dnp3::app::control::Group41Var2);
reject_control!(dnp3::app::control::Group41Var3);
reject_control!(dnp3::app::control::Group41Var4);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drift_is_bounded() {
        let mut p = Plant::new(7);
        for _ in 0..5000 {
            p.step();
            for c in &p.analog {
                assert!(c.value >= c.lo && c.value <= c.hi, "{} out of bounds: {}", c.name, c.value);
            }
        }
    }

    #[test]
    fn models_four_tanks_and_alarms() {
        let p = Plant::new(1);
        assert_eq!((p.analog.len(), p.binary.len()), (16, 16));
        assert!(p.analog.iter().any(|c| c.name == "tank4_temp_f"));
        assert!(p.binary.iter().any(|c| c.name == "tank2_overfill_alarm"));
    }

    #[test]
    fn drift_is_deterministic() {
        let mut a = Plant::new(42);
        let mut b = Plant::new(42);
        for _ in 0..100 {
            a.step();
            b.step();
        }
        assert_eq!(a.analog_values(), b.analog_values());
        assert_eq!(a.binary_values(), b.binary_values());
    }

    /// Real round-trip: run our outstation and read it back with the dnp3
    /// crate's own master API, proving a real DNP3 master can poll it.
    #[tokio::test]
    async fn master_integrity_poll_reads_points() {
        use dnp3::app::measurement::{AnalogInput, BinaryInput};
        use dnp3::app::{ConnectStrategy, MaybeAsync, ResponseHeader};
        use dnp3::link::{EndpointAddress, LinkErrorMode};
        use dnp3::master::{
            AssociationConfig, Classes, EventClasses, HeaderInfo, MasterChannelConfig,
            ReadRequest, ReadType,
        };
        use dnp3::tcp::{spawn_master_tcp_client, EndpointList};
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        let port = 20101; // fixed test port, distinct from the protocol's default 20000
        let opts = OtOpts {
            tick: Duration::from_millis(50),
            duration: Some(Duration::from_secs(5)),
            seed: 1,
            verbose: false,
            tui: false,
        };
        std::thread::spawn(move || {
            let _ = serve("127.0.0.1", port, &opts);
        });
        tokio::time::sleep(Duration::from_millis(400)).await;

        #[derive(Default)]
        struct Captured {
            analog: Vec<f64>,
            binary: Vec<bool>,
        }

        struct Handler(Arc<Mutex<Captured>>);
        impl dnp3::master::ReadHandler for Handler {
            fn begin_fragment(&mut self, _rt: ReadType, _h: ResponseHeader) -> MaybeAsync<()> {
                MaybeAsync::ready(())
            }
            fn handle_analog_input(
                &mut self,
                _info: HeaderInfo,
                iter: &mut dyn Iterator<Item = (AnalogInput, u16)>,
            ) {
                let mut c = self.0.lock().unwrap();
                for (v, _idx) in iter {
                    c.analog.push(v.value);
                }
            }
            fn handle_binary_input(
                &mut self,
                _info: HeaderInfo,
                iter: &mut dyn Iterator<Item = (BinaryInput, u16)>,
            ) {
                let mut c = self.0.lock().unwrap();
                for (v, _idx) in iter {
                    c.binary.push(v.value);
                }
            }
        }

        #[derive(Copy, Clone)]
        struct NullAssoc;
        impl dnp3::master::AssociationHandler for NullAssoc {}
        impl dnp3::master::AssociationInformation for NullAssoc {}

        let mut channel = spawn_master_tcp_client(
            LinkErrorMode::Close,
            MasterChannelConfig::new(EndpointAddress::try_new(1).unwrap()),
            EndpointList::new(format!("127.0.0.1:{port}"), &[]),
            ConnectStrategy::default(),
            dnp3::app::NullListener::create(),
        );
        channel.enable().await.unwrap();

        let captured = Arc::new(Mutex::new(Captured::default()));
        let mut association = channel
            .add_association(
                EndpointAddress::try_new(10).unwrap(),
                AssociationConfig::new(
                    EventClasses::none(),
                    EventClasses::none(),
                    Classes::none(),
                    EventClasses::none(),
                ),
                Box::new(Handler(captured.clone())),
                Box::new(NullAssoc),
                Box::new(NullAssoc),
            )
            .await
            .unwrap();

        association
            .read(ReadRequest::ClassScan(Classes::class0()))
            .await
            .unwrap();

        let c = captured.lock().unwrap();
        assert_eq!(c.analog.len(), 16, "expected 16 analog points, got {:?}", c.analog);
        assert_eq!(c.binary.len(), 16, "expected 16 binary points, got {:?}", c.binary);
        for v in &c.analog {
            assert!(v.is_finite());
        }
        println!("master read analog={:?} binary={:?}", c.analog, c.binary);
    }
}
