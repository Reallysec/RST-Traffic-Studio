//! IEC 60870-5-104 telemetry server: reports a handful of measured points to
//! a monitoring client over the standard APCI/ASDU framing, so an IEC-104
//! aware SIEM or master station sees realistic, slowly-drifting spontaneous
//! measurements.
//!
//! device_info: models a Siemens SIMATIC RTU, per mushorg/conpot's
//! `conpot/templates/IEC104/IEC104.xml` `<device_info>` (vendor Siemens,
//! product SIMATIC; GPLv2-or-later, see `licenses/conpot-GPL-2.0.txt`). The
//! IOAs are real addresses from that template's "MeasuredValueFloatingPoint"
//! (type 13 / M_ME_NC_1) category — its register names are the address's
//! high/low bytes as `<hi>_<lo>` (see conpot's `DeviceDataController.py`
//! `addr_in_hex`/`hex_in_addr`); IOA = (hi << 8) | lo. We use registers
//! 107_3, 107_77 and 107_78 → IOAs 27395, 27469, 27470, relabelled here for
//! substation analog telemetry (voltage/power/frequency) since Conpot's own
//! template leaves these points unnamed.
//!
//! ponytail: framing covers one common address, one ASDU per I-frame (several
//! objects packed per ASDU, SQ=0, at most 30 so the APDU stays <= 253 bytes),
//! send/recv sequence counting with the k=12 window (excess ASDUs queue until
//! the master acks), and station general interrogation (C_IC_NA_1, QOI 20 only:
//! ACT-CON, all points as COT 20, ACT-TERM). Other QOI groups, other commands
//! and t1/t2/t3 timers are ignored. Upgrade path: group interrogation,
//! SQ=1 packing for contiguous IOAs, the template's SinglePoint/DoublePoint
//! status points, once a scenario needs them. Framing hand-rolled from the public IEC 60870-5-104
//! standard; no third-party framing code copied, only the device_info +
//! IOAs above.

use super::OtOpts;
use anyhow::Result;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::time::Duration;

const START: u8 = 0x68;

// U-format control-field function codes (octet 1; octets 2-4 are 0x00).
const STARTDT_ACT: u8 = 0x07;
const STARTDT_CON: u8 = 0x0B;
const STOPDT_ACT: u8 = 0x13;
const STOPDT_CON: u8 = 0x23;
const TESTFR_ACT: u8 = 0x43;
const TESTFR_CON: u8 = 0x83;

const TYPE_M_ME_NC_1: u8 = 13; // measured value, short floating point
const TYPE_C_IC_NA_1: u8 = 100; // general interrogation command
const COT_SPONTANEOUS: u8 = 3;
const COT_ACTIVATION: u8 = 6;
const COT_ACT_CON: u8 = 7;
const COT_ACT_TERM: u8 = 10;
const COT_INTERROGATED: u8 = 20; // interrogated by station
const QOI_STATION: u8 = 20;
const K_WINDOW: u16 = 12; // max unacknowledged I-frames
const MAX_OBJ_PER_ASDU: usize = 30; // (249-byte ASDU max - 6 header) / 8 per object
const COMMON_ADDRESS: u16 = 1; // ponytail: single ASDU common address

/// Build a 6-byte U-format APDU for the given function code.
fn u_frame(func: u8) -> [u8; 6] {
    [START, 0x04, func, 0x00, 0x00, 0x00]
}

/// Build an ASDU (type id 13, non-sequential) for the given (IOA, value) points.
fn encode_asdu(cot: u8, ca: u16, points: &[(u32, f32)]) -> Vec<u8> {
    let mut asdu = Vec::with_capacity(6 + points.len() * 8);
    asdu.push(TYPE_M_ME_NC_1);
    asdu.push((points.len() as u8) & 0x7F); // VSQ: SQ=0 (non-sequential), count
    asdu.push(cot);
    asdu.push(0x00); // originator address
    asdu.extend_from_slice(&ca.to_le_bytes());
    for (ioa, val) in points {
        asdu.extend_from_slice(&ioa.to_le_bytes()[..3]); // 3-byte IOA, little-endian
        asdu.extend_from_slice(&val.to_le_bytes()); // IEEE754 short float, little-endian
        asdu.push(0x00); // quality descriptor: good
    }
    asdu
}

/// Pack points into as many type-13 ASDUs as the APDU size limit needs.
fn encode_points(cot: u8, ca: u16, points: &[(u32, f32)]) -> Vec<Vec<u8>> {
    points.chunks(MAX_OBJ_PER_ASDU).map(|c| encode_asdu(cot, ca, c)).collect()
}

/// C_IC_NA_1 ASDU (activation confirmation/termination share this layout).
fn encode_ic(cot: u8, ca: u16, qoi: u8) -> Vec<u8> {
    let mut a = vec![TYPE_C_IC_NA_1, 1, cot, 0x00];
    a.extend_from_slice(&ca.to_le_bytes());
    a.extend_from_slice(&[0, 0, 0, qoi]); // IOA 0 + QOI
    a
}

/// ASDUs to send in answer to a received ASDU; only station interrogation is served.
fn handle_asdu(asdu: &[u8], points: &[(u32, f32)]) -> Vec<Vec<u8>> {
    // type, vsq, cot, oa, ca(2), ioa(3), qoi
    if asdu.len() < 10 || asdu[0] != TYPE_C_IC_NA_1 || asdu[2] & 0x3F != COT_ACTIVATION {
        return vec![];
    }
    if asdu[9] != QOI_STATION {
        return vec![]; // ponytail: group interrogation (QOI 21-36) not modelled
    }
    let mut out = vec![encode_ic(COT_ACT_CON, COMMON_ADDRESS, QOI_STATION)];
    out.extend(encode_points(COT_INTERROGATED, COMMON_ADDRESS, points));
    out.push(encode_ic(COT_ACT_TERM, COMMON_ADDRESS, QOI_STATION));
    out
}

/// Receive sequence number N(R) from octets 3-4 of the control field.
fn nr(apdu: &[u8]) -> u16 {
    (apdu[2] as u16 >> 1) | ((apdu[3] as u16) << 7)
}

/// Build an I-format APDU carrying `asdu`, with the given send/receive sequence numbers.
fn build_iframe(send_seq: u16, recv_seq: u16, asdu: &[u8]) -> Vec<u8> {
    let mut apdu = Vec::with_capacity(6 + asdu.len());
    apdu.push(START);
    apdu.push((4 + asdu.len()) as u8);
    apdu.push(((send_seq << 1) & 0xFF) as u8);
    apdu.push((send_seq >> 7) as u8);
    apdu.push(((recv_seq << 1) & 0xFF) as u8);
    apdu.push((recv_seq >> 7) as u8);
    apdu.extend_from_slice(asdu);
    apdu
}

/// Build a 6-byte S-format APDU acknowledging up to `recv_seq`.
fn s_frame(recv_seq: u16) -> [u8; 6] {
    [
        START,
        0x04,
        0x01,
        0x00,
        ((recv_seq << 1) & 0xFF) as u8,
        (recv_seq >> 7) as u8,
    ]
}

/// A drifting measured point (flow/temp/pressure-style short float).
struct Point {
    name: &'static str,
    ioa: u32,
    value: f32,
    lo: f32,
    hi: f32,
    jitter: f32,
}

impl Point {
    fn step(&mut self, rng: &mut StdRng) {
        let delta = rng.gen_range(-self.jitter..=self.jitter);
        self.value = (self.value + delta).clamp(self.lo, self.hi);
    }
}

/// The simulated process: a handful of measured points reported spontaneously.
pub struct Plant {
    points: Vec<Point>,
    rng: StdRng,
    pub tick: u64,
}

impl Plant {
    pub fn new(seed: u64) -> Self {
        Plant {
            points: vec![
                Point { name: "bus_voltage_kv", ioa: 27395, value: 110.0, lo: 100.0, hi: 125.0, jitter: 0.3 },
                Point { name: "active_power_mw", ioa: 27469, value: 45.0, lo: 0.0, hi: 120.0, jitter: 1.5 },
                Point { name: "frequency_hz", ioa: 27470, value: 50.0, lo: 49.5, hi: 50.5, jitter: 0.02 },
            ],
            rng: StdRng::seed_from_u64(seed),
            tick: 0,
        }
    }

    pub fn step(&mut self) {
        for p in &mut self.points {
            p.step(&mut self.rng);
        }
        self.tick += 1;
    }

    pub fn values(&self) -> Vec<(u32, f32)> {
        self.points.iter().map(|p| (p.ioa, p.value)).collect()
    }

    /// One-line snapshot for `--verbose`.
    pub fn snapshot_line(&self) -> String {
        let parts: Vec<String> =
            self.points.iter().map(|p| format!("{}={:.2}", p.name, p.value)).collect();
        format!("tick {:>5}  {}", self.tick, parts.join(" "))
    }

    /// Protocol-independent snapshot for the TUI panel.
    pub fn snapshot(&self) -> super::OtSnapshot {
        super::OtSnapshot {
            tick: self.tick,
            rows: self.points.iter().map(|p| (p.name.to_string(), p.value as f64)).collect(),
        }
    }
}

/// Stand up the IEC-104 server and run the drift tick loop until `duration`
/// (or Ctrl-C). A background task steps the process; each connection runs
/// its own handshake + I-frame reporting loop with its own sequence numbers.
pub fn serve(bind: &str, port: u16, opts: &OtOpts) -> Result<()> {
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async move {
        let plant = Arc::new(Mutex::new(Plant::new(opts.seed)));
        let shared: super::Shared = Arc::new(Mutex::new(super::OtSnapshot::default()));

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
            "ot iec104: listening on {bind}:{port} (M_ME_NC_1 short-float, CA={COMMON_ADDRESS}), tick={:?} — dev/lab-only",
            tick
        );

        let accept_loop = async {
            loop {
                let (stream, addr) = listener.accept().await?;
                let plant = plant.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_conn(stream, plant, tick).await {
                        eprintln!("ot iec104: connection {addr} error: {e}");
                    }
                });
            }
            #[allow(unreachable_code)]
            anyhow::Ok(())
        };

        // TUI mode is interactive (quit with q), so it ignores --duration.
        let dur = if opts.tui { None } else { opts.duration };
        let run = async {
            match dur {
                Some(d) => {
                    tokio::select! {
                        r = accept_loop => { r?; }
                        _ = tokio::time::sleep(d) => {}
                    }
                }
                None => accept_loop.await?,
            }
            anyhow::Ok(())
        };
        let endpoint = format!("iec104 tcp://{bind}:{port} (CA={COMMON_ADDRESS})");
        super::serve_with_optional_tui(run, opts.tui, shared, "IEC-104", &endpoint).await
    })
}

/// Read one APDU body (control field + optional ASDU) after the 0x68 start
/// byte + length octet. Returns `None` on clean EOF.
async fn read_apdu(stream: &mut tokio::net::TcpStream) -> Result<Option<Vec<u8>>> {
    use tokio::io::AsyncReadExt;

    let mut start = [0u8; 1];
    if stream.read_exact(&mut start).await.is_err() {
        return Ok(None);
    }
    if start[0] != START {
        // ponytail: no resync logic for a corrupt stream — just drop the connection.
        anyhow::bail!("expected APCI start byte 0x68, got {:#04x}", start[0]);
    }
    let mut len = [0u8; 1];
    stream.read_exact(&mut len).await?;
    let mut body = vec![0u8; len[0] as usize];
    stream.read_exact(&mut body).await?;
    Ok(Some(body))
}

/// Per-connection handshake + spontaneous I-frame reporting loop.
async fn handle_conn(
    mut stream: tokio::net::TcpStream,
    plant: std::sync::Arc<std::sync::Mutex<Plant>>,
    tick: Duration,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    let mut started = false;
    let mut send_seq: u16 = 0;
    let mut recv_seq: u16 = 0;
    let mut acked: u16 = 0; // peer's N(R): next send_seq it expects
    // ASDUs waiting for window space (k=12). ponytail: spontaneous ticks are
    // skipped while this is non-empty, so it never grows beyond one GI reply.
    let mut pending: std::collections::VecDeque<Vec<u8>> = Default::default();
    let mut iv = tokio::time::interval(tick);
    iv.tick().await; // don't fire immediately on connect

    loop {
        tokio::select! {
            apdu = read_apdu(&mut stream) => {
                let apdu = match apdu? {
                    Some(a) if a.len() >= 4 => a,
                    Some(_) => continue,
                    None => return Ok(()),
                };
                let ctrl0 = apdu[0];
                if ctrl0 & 0x01 == 0 {
                    // I-format from client: count it toward our receive sequence.
                    recv_seq = recv_seq.wrapping_add(1) & 0x7FFF;
                    acked = nr(&apdu);
                    stream.write_all(&s_frame(recv_seq)).await?;
                    if started {
                        let points = { plant.lock().unwrap().values() };
                        pending.extend(handle_asdu(&apdu[4..], &points));
                    }
                } else if ctrl0 & 0x03 == 0x01 {
                    acked = nr(&apdu); // S-format: pure ack, frees window space
                } else {
                    let resp = match ctrl0 {
                        STARTDT_ACT => { started = true; Some(STARTDT_CON) }
                        STOPDT_ACT => { started = false; pending.clear(); Some(STOPDT_CON) }
                        TESTFR_ACT => Some(TESTFR_CON),
                        _ => None,
                    };
                    if let Some(func) = resp {
                        stream.write_all(&u_frame(func)).await?;
                    }
                }
            }
            _ = iv.tick(), if started && pending.is_empty() => {
                let points = { plant.lock().unwrap().values() };
                pending.extend(encode_points(COT_SPONTANEOUS, COMMON_ADDRESS, &points));
            }
        }
        // Send queued ASDUs while fewer than k are unacknowledged.
        while started && send_seq.wrapping_sub(acked) & 0x7FFF < K_WINDOW {
            let Some(asdu) = pending.pop_front() else { break };
            stream.write_all(&build_iframe(send_seq, recv_seq, &asdu)).await?;
            send_seq = send_seq.wrapping_add(1) & 0x7FFF;
        }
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
            for pt in &p.points {
                assert!(pt.value >= pt.lo && pt.value <= pt.hi, "{} out of bounds: {}", pt.name, pt.value);
            }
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

    #[test]
    fn startdt_confirmation_known_answer() {
        assert_eq!(u_frame(STARTDT_CON), [0x68, 0x04, 0x0B, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn startdt_activation_known_answer() {
        assert_eq!(u_frame(STARTDT_ACT), [0x68, 0x04, 0x07, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn iframe_known_answer_one_point() {
        let asdu = encode_asdu(COT_SPONTANEOUS, COMMON_ADDRESS, &[(4001u32, 42.5f32)]);
        let frame = build_iframe(0, 0, &asdu);

        assert_eq!(frame[0], START);
        assert_eq!(frame[1] as usize, frame.len() - 2);
        assert_eq!(&frame[2..6], &[0, 0, 0, 0]); // seq 0/0, I-format marker

        assert_eq!(frame[6], TYPE_M_ME_NC_1);
        assert_eq!(frame[7] & 0x7F, 1); // one object, SQ=0
        assert_eq!(frame[8], COT_SPONTANEOUS);
        assert_eq!(u16::from_le_bytes([frame[10], frame[11]]), COMMON_ADDRESS);

        let ioa = u32::from_le_bytes([frame[12], frame[13], frame[14], 0]);
        assert_eq!(ioa, 4001);
        let val = f32::from_le_bytes([frame[15], frame[16], frame[17], frame[18]]);
        assert!((val - 42.5).abs() < 1e-6);
        assert_eq!(frame[19], 0); // quality: good
    }

    #[test]
    fn seq_numbers_encoded_in_control_field() {
        let asdu = encode_asdu(COT_SPONTANEOUS, COMMON_ADDRESS, &[(4001, 1.0)]);
        let frame = build_iframe(5, 3, &asdu);
        assert_eq!(&frame[2..4], &[0x0A, 0x00]); // send seq 5 -> 5<<1
        assert_eq!(&frame[4..6], &[0x06, 0x00]); // recv seq 3 -> 3<<1
    }

    fn ic_act(qoi: u8) -> Vec<u8> {
        encode_ic(COT_ACTIVATION, COMMON_ADDRESS, qoi)
    }

    #[test]
    fn general_interrogation_sequence() {
        let pts = Plant::new(1).values();
        let out = handle_asdu(&ic_act(QOI_STATION), &pts);
        assert_eq!(out.len(), 3);
        // ACT-CON: type 100, VSQ 1, COT 7, QOI 20
        assert_eq!((out[0][0], out[0][1], out[0][2], out[0][9]), (100, 1, COT_ACT_CON, 20));
        // data: type 13, VSQ = point count (SQ=0), COT 20
        assert_eq!((out[1][0], out[1][1], out[1][2]), (13, pts.len() as u8, COT_INTERROGATED));
        assert_eq!(out[1].len(), 6 + pts.len() * 8);
        // ACT-TERM: COT 10
        assert_eq!((out[2][0], out[2][2]), (100, COT_ACT_TERM));
    }

    #[test]
    fn interrogation_ignores_other_qoi_and_types() {
        let pts = Plant::new(1).values();
        assert!(handle_asdu(&ic_act(21), &pts).is_empty());
        assert!(handle_asdu(&encode_asdu(COT_SPONTANEOUS, 1, &pts), &pts).is_empty());
    }

    #[test]
    fn large_reply_respects_apdu_limit() {
        let pts: Vec<(u32, f32)> = (0..70).map(|i| (i, 0.0)).collect();
        let out = handle_asdu(&ic_act(QOI_STATION), &pts);
        let counts: Vec<u8> = out[1..out.len() - 1].iter().map(|a| a[1]).collect();
        assert_eq!(counts, [30, 30, 10]);
        for a in &out {
            assert!(build_iframe(0, 0, a)[1] as usize <= 253);
        }
    }

    #[test]
    fn nr_decodes_ack() {
        assert_eq!(nr(&build_iframe(0, 300, &[0; 4])[2..]), 300);
        assert_eq!(nr(&s_frame(5)[2..]), 5);
    }
}
