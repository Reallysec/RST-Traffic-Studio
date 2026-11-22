//! Modbus TCP slave (roadmap P3-⑪): exposes a small set of holding/input
//! registers modelling a PLC-controlled process, whose sensor values drift on
//! every tick with occasional anomalies. A Modbus master (`mbpoll`, ModbusPal,
//! a SIEM's Modbus DSM) polls it and sees live, moving process data.
//!
//! device_info: models a Siemens SIMATIC S7-200 PLC — vendor/product/address
//! layout ported from mushorg/conpot's `conpot/templates/default/modbus.xml`
//! (GPLv2-or-later; see `licenses/conpot-GPL-2.0.txt`). The template maps
//! Modbus analog-input registers 30001-30008 to S7-200 AIW0-AIW14 and holding
//! registers 40001-40008 to S7 VW memory; we model all 8 analog inputs and
//! 8 holding words with that same addressing.
//!
//! ponytail: all 8 analog-input / 8 holding-register channels of Conpot's
//! slave 2 are modelled; the channel names are invented (Conpot only fixes the
//! addresses). Upgrade path: port the S7-200 coil/discrete-input blocks
//! (Q0.0-Q15.7, I0.0-I3.7; slaves 0/1/255) once a scenario needs binary
//! points over Modbus. See docs/ROADMAP.md P3.

use super::OtOpts;
use anyhow::Result;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

/// A drifting sensor/actuator channel with a nominal value and safe bounds.
pub(crate) struct Channel {
    name: &'static str,
    value: i32,
    lo: i32,
    hi: i32,
    /// Max +/- random-walk step per tick.
    jitter: i32,
}

impl Channel {
    fn new(name: &'static str, nominal: i32, lo: i32, hi: i32, jitter: i32) -> Self {
        Channel { name, value: nominal, lo, hi, jitter }
    }

    /// One drift step: bounded random walk, with a rare larger anomaly spike.
    fn step(&mut self, rng: &mut StdRng) {
        let mut delta = rng.gen_range(-self.jitter..=self.jitter);
        // ponytail: ~3% chance of an anomaly excursion (attack/fault signature).
        if rng.gen_bool(0.03) {
            delta += rng.gen_range(-self.jitter * 8..=self.jitter * 8);
        }
        self.value = (self.value + delta).clamp(self.lo, self.hi);
    }

    fn reg(&self) -> u16 {
        self.value as u16
    }
}

/// The simulated process: input registers (read-only sensors) + holding
/// registers (setpoints/actuators an operator or attacker can write).
pub struct Plant {
    pub input: Vec<Channel>,
    pub holding: Vec<Channel>,
    rng: StdRng,
    pub tick: u64,
}

impl Plant {
    pub fn new(seed: u64) -> Self {
        Plant {
            // input registers (30001-30008): S7-200 analog inputs AIW0-AIW14,
            // scaled x10 the way S7-200 analog channels report engineering
            // units (raw word / 10 = physical value).
            input: vec![
                Channel::new("AIW0_temp_c_x10", 650, 400, 950, 4),
                Channel::new("AIW2_pressure_bar_x10", 42, 10, 90, 2),
                Channel::new("AIW4_flow_lpm", 120, 0, 250, 3),
                Channel::new("AIW6_motor_rpm", 1480, 0, 1800, 12),
                Channel::new("AIW8_level_pct", 55, 0, 100, 1),
                Channel::new("AIW10_ph_x10", 70, 40, 100, 1),
                Channel::new("AIW12_vibration_mms_x10", 25, 0, 150, 2),
                Channel::new("AIW14_supply_voltage_v", 230, 200, 250, 1),
            ],
            // holding registers (40001-40008): S7 VW memory words carrying
            // commanded setpoints (drift little on their own).
            holding: vec![
                Channel::new("VW0_temp_setpoint_x10", 700, 400, 950, 0),
                Channel::new("VW2_pump_speed_cmd_pct", 75, 0, 100, 0),
                Channel::new("VW4_valve_open_pct", 60, 0, 100, 0),
                Channel::new("VW6_run_mode", 1, 0, 1, 0),
                Channel::new("VW8_pressure_setpoint_x10", 45, 10, 90, 0),
                Channel::new("VW10_flow_setpoint_lpm", 120, 0, 250, 0),
                Channel::new("VW12_level_alarm_pct", 90, 0, 100, 0),
                Channel::new("VW14_motor_rpm_setpoint", 1500, 0, 1800, 0),
            ],
            rng: StdRng::seed_from_u64(seed),
            tick: 0,
        }
    }

    /// Advance the process one tick.
    pub fn step(&mut self) {
        for c in &mut self.input {
            c.step(&mut self.rng);
        }
        for c in &mut self.holding {
            c.step(&mut self.rng);
        }
        self.tick += 1;
    }

    pub fn input_regs(&self) -> Vec<u16> {
        self.input.iter().map(Channel::reg).collect()
    }

    pub fn holding_regs(&self) -> Vec<u16> {
        self.holding.iter().map(Channel::reg).collect()
    }

    /// Read `cnt` registers from `regs` starting at `addr`, or None if out of range.
    fn read_slice(regs: &[u16], addr: u16, cnt: u16) -> Option<Vec<u16>> {
        let (a, c) = (addr as usize, cnt as usize);
        regs.get(a..a + c).map(<[u16]>::to_vec)
    }

    /// Write a holding register (a master/attacker changing a setpoint), clamped
    /// to the channel's safe bounds. Returns false if the address is invalid.
    pub fn set_holding(&mut self, addr: u16, val: u16) -> bool {
        match self.holding.get_mut(addr as usize) {
            Some(c) => {
                c.value = (val as i32).clamp(c.lo, c.hi);
                true
            }
            None => false,
        }
    }

    /// One-line snapshot for `--verbose`.
    pub fn snapshot_line(&self) -> String {
        let parts: Vec<String> = self
            .input
            .iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect();
        format!("tick {:>5}  {}", self.tick, parts.join(" "))
    }

    /// Protocol-independent snapshot for the TUI panel.
    pub fn snapshot(&self) -> super::OtSnapshot {
        let rows = self
            .input
            .iter()
            .chain(self.holding.iter())
            .map(|c| (c.name.to_string(), c.value as f64))
            .collect();
        super::OtSnapshot { tick: self.tick, rows }
    }
}

/// Stand up the Modbus TCP slave and run the drift tick loop until `duration`
/// (or Ctrl-C). A background task steps the process; incoming reads see the
/// live registers, writes update holding setpoints.
pub fn serve(bind: &str, port: u16, opts: &OtOpts) -> Result<()> {
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;
    use tokio_modbus::server::tcp::{accept_tcp_connection, Server};

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async move {
        let plant = Arc::new(Mutex::new(Plant::new(opts.seed)));
        let shared: super::Shared = Arc::new(Mutex::new(super::OtSnapshot::default()));

        // Drift task: advance the process every tick.
        let tp = plant.clone();
        let sh = shared.clone();
        let (tick, verbose, tui) = (opts.tick, opts.verbose, opts.tui);
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(tick);
            loop {
                iv.tick().await;
                let mut p = tp.lock().unwrap();
                p.step();
                *sh.lock().unwrap() = p.snapshot();
                if verbose && !tui {
                    println!("{}", p.snapshot_line());
                }
            }
        });

        let listener = TcpListener::bind((bind, port)).await?;
        println!(
            "ot modbus: listening on {bind}:{port} (unit 1), tick={:?} — dev/lab-only",
            tick
        );
        let server = Server::new(listener);
        let on_connected = {
            let plant = plant.clone();
            move |stream, addr| {
                let plant = plant.clone();
                async move {
                    accept_tcp_connection(stream, addr, |_addr| {
                        Ok(Some(PlantService { plant: plant.clone() }))
                    })
                }
            }
        };
        let on_error = |err| eprintln!("ot modbus: connection error: {err}");

        // TUI mode is interactive (quit with q), so it ignores --duration.
        let dur = if opts.tui { None } else { opts.duration };
        let run = async {
            match dur {
                Some(d) => {
                    server
                        .serve_until(&on_connected, on_error, tokio::time::sleep(d))
                        .await?;
                }
                None => server.serve(&on_connected, on_error).await?,
            }
            anyhow::Ok(())
        };
        let endpoint = format!("modbus tcp://{bind}:{port} (unit 1)");
        super::serve_with_optional_tui(run, opts.tui, shared, "Modbus", &endpoint).await
    })
}

/// Modbus service backed by the shared [`Plant`].
struct PlantService {
    plant: std::sync::Arc<std::sync::Mutex<Plant>>,
}

impl tokio_modbus::server::Service for PlantService {
    type Request = tokio_modbus::Request<'static>;
    type Response = tokio_modbus::Response;
    type Exception = tokio_modbus::ExceptionCode;
    type Future = std::future::Ready<Result<Self::Response, Self::Exception>>;

    fn call(&self, req: Self::Request) -> Self::Future {
        use tokio_modbus::{ExceptionCode, Request, Response};
        let mut p = self.plant.lock().unwrap();
        let res = match req {
            Request::ReadInputRegisters(addr, cnt) => Plant::read_slice(&p.input_regs(), addr, cnt)
                .map(Response::ReadInputRegisters)
                .ok_or(ExceptionCode::IllegalDataAddress),
            Request::ReadHoldingRegisters(addr, cnt) => {
                Plant::read_slice(&p.holding_regs(), addr, cnt)
                    .map(Response::ReadHoldingRegisters)
                    .ok_or(ExceptionCode::IllegalDataAddress)
            }
            Request::WriteSingleRegister(addr, val) => {
                if p.set_holding(addr, val) {
                    Ok(Response::WriteSingleRegister(addr, val))
                } else {
                    Err(ExceptionCode::IllegalDataAddress)
                }
            }
            // ponytail: read/write-single cover mbpoll + the common DSMs; add
            // multi-write when a scenario needs it.
            _ => Err(ExceptionCode::IllegalFunction),
        };
        std::future::ready(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drift_is_bounded() {
        let mut p = Plant::new(7);
        for _ in 0..5000 {
            p.step();
            for c in p.input.iter().chain(p.holding.iter()) {
                assert!(c.value >= c.lo && c.value <= c.hi, "{} out of bounds: {}", c.name, c.value);
            }
        }
    }

    #[test]
    fn models_all_eight_registers() {
        let p = Plant::new(1);
        assert_eq!((p.input_regs().len(), p.holding_regs().len()), (8, 8));
    }

    #[test]
    fn drift_is_deterministic() {
        let mut a = Plant::new(42);
        let mut b = Plant::new(42);
        for _ in 0..100 {
            a.step();
            b.step();
        }
        assert_eq!(a.input_regs(), b.input_regs());
        assert_eq!(a.holding_regs(), b.holding_regs());
    }
}
