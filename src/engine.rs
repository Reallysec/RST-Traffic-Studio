//! Scenario execution: expand macros into atomic ops, render each with the
//! target's format-pack, deliver it (or preview it on dry-run), and pace with
//! real gaps divided by `--speed`. Progress is reported through a callback so
//! the plain runner and the TUI share one execution path.

use crate::emit::Emitter;
use crate::model::{Op, Scenario, Step};
use crate::render::{FormatPack, RenderCtx, Rendered};
use anyhow::Result;
use std::time::Duration;

pub struct RunOpts {
    pub speed: f64,
    pub dry_run: bool,
    pub seed: u64,
    /// Run only this stage id, if set.
    pub stage: Option<u32>,
}

pub enum Progress<'a> {
    Stage {
        id: u32,
        name: &'a str,
        mitre: &'a [String],
        note: &'a str,
        idx: usize,
        total: usize,
    },
    Event {
        preview: String,
        emitted: u64,
    },
}

/// The nmap-style port list proven in stage 1 (verbatim from attack_sim.py).
fn default_ports() -> Vec<u16> {
    let mut set: Vec<u16> = vec![
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 993, 995, 1433, 1521,
        2049, 3306, 3389, 4443, 5432, 5900, 5985, 5986, 6379, 7001, 8000, 8080, 8443, 8888, 9200,
        9300, 10000, 27017, 50000, 47001, 49152, 4444, 1080, 8009, 8081, 8181, 9090, 9443, 10443,
    ];
    set.extend(8000u16..8072);
    set.sort_unstable();
    set.dedup();
    set
}

fn sleep(secs: f64, opts: &RunOpts) {
    if !opts.dry_run && secs > 0.0 {
        std::thread::sleep(Duration::from_secs_f64(secs / opts.speed));
    }
}

/// Run a scenario against an emitter using its format-pack.
pub fn run(
    sc: &Scenario,
    emitter: &mut dyn Emitter,
    pack: &dyn FormatPack,
    opts: &RunOpts,
    mut on: impl FnMut(Progress),
) -> Result<u64> {
    let mut ctx = RenderCtx::new(opts.seed);
    let stages: Vec<_> = sc
        .stages
        .iter()
        .filter(|s| opts.stage.map_or(true, |want| s.id == want))
        .collect();
    let total = stages.len();
    let mut emitted = 0u64;
    let run_full = opts.stage.is_none();

    for (idx, stage) in stages.iter().enumerate() {
        on(Progress::Stage {
            id: stage.id,
            name: &stage.name,
            mitre: &stage.mitre,
            note: &stage.note,
            idx,
            total,
        });

        for step in &stage.steps {
            emit_step(step, emitter, pack, opts, &mut ctx, &mut emitted, &mut on)?;
        }

        if run_full && idx + 1 < total {
            sleep(stage.gap_after, opts);
        }
    }

    emitter.flush()?;
    Ok(emitted)
}

#[allow(clippy::too_many_arguments)]
fn emit_step(
    step: &Step,
    emitter: &mut dyn Emitter,
    pack: &dyn FormatPack,
    opts: &RunOpts,
    ctx: &mut RenderCtx,
    emitted: &mut u64,
    on: &mut impl FnMut(Progress),
) -> Result<()> {
    if step.op.is_macro() {
        return expand_macro(step, emitter, pack, opts, ctx, emitted, on);
    }
    for _ in 0..step.repeat.max(1) {
        emit_one(&step.op, emitter, pack, ctx, emitted, on)?;
        sleep(step.pause, opts);
    }
    Ok(())
}

fn emit_one(
    op: &Op,
    emitter: &mut dyn Emitter,
    pack: &dyn FormatPack,
    ctx: &mut RenderCtx,
    emitted: &mut u64,
    on: &mut impl FnMut(Progress),
) -> Result<()> {
    let rendered = pack.render(op, ctx);
    if matches!(rendered, Rendered::Skip) {
        return Ok(()); // no representation in this target's modality
    }
    let preview = preview(&rendered);
    emitter.deliver(&rendered)?;
    *emitted += 1;
    on(Progress::Event {
        preview,
        emitted: *emitted,
    });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn expand_macro(
    step: &Step,
    emitter: &mut dyn Emitter,
    pack: &dyn FormatPack,
    opts: &RunOpts,
    ctx: &mut RenderCtx,
    emitted: &mut u64,
    on: &mut impl FnMut(Progress),
) -> Result<()> {
    match &step.op {
        Op::PortSweep {
            src,
            dst,
            ports,
            sweeps,
            step_pause,
            sweep_gap,
        } => {
            let ports = if ports.is_empty() {
                default_ports()
            } else {
                ports.clone()
            };
            for sweep in 0..*sweeps {
                for (i, p) in ports.iter().enumerate() {
                    let op = Op::FirewallDeny {
                        src: src.clone(),
                        sport: Some((40000 + sweep * 1000 + i as u32) as u16),
                        dst: dst.clone(),
                        dport: *p,
                        proto: "tcp".into(),
                    };
                    emit_one(&op, emitter, pack, ctx, emitted, on)?;
                    sleep(*step_pause, opts);
                }
                sleep(*sweep_gap, opts);
            }
        }
        Op::PasswordSpray {
            dst,
            src_ip,
            ws,
            users,
            rounds,
            step_pause,
            round_gap,
        } => {
            for _ in 0..*rounds {
                for u in users {
                    let op = Op::WinLogonFail {
                        host: dst.clone(),
                        user: u.clone(),
                        src_ip: src_ip.clone(),
                        ws: ws.clone(),
                    };
                    emit_one(&op, emitter, pack, ctx, emitted, on)?;
                    sleep(*step_pause, opts);
                }
                sleep(*round_gap, opts);
            }
        }
        Op::SshBrute {
            host,
            user,
            src_ip,
            base_port,
            count,
            step_pause,
        } => {
            for i in 0..*count {
                let op = Op::SshFail {
                    host: host.clone(),
                    user: user.clone(),
                    src_ip: src_ip.clone(),
                    port: base_port + i as u16,
                };
                emit_one(&op, emitter, pack, ctx, emitted, on)?;
                sleep(*step_pause, opts);
            }
        }
        Op::Noise { count, step_pause } => {
            for _ in 0..*count {
                let op = noise_op(ctx);
                emit_one(&op, emitter, pack, ctx, emitted, on)?;
                sleep(*step_pause, opts);
            }
        }
        Op::WebNoise { count, step_pause } => {
            for _ in 0..*count {
                let op = web_noise_op(ctx);
                emit_one(&op, emitter, pack, ctx, emitted, on)?;
                sleep(*step_pause, opts);
            }
        }
        Op::DgaBeacon { seed, tld, count, step_pause } => {
            let mut lcg = *seed;
            for _ in 0..*count {
                let op = Op::DnsQuery {
                    qname: format!("{}.{tld}", dga_label(&mut lcg)),
                    qtype: "A".into(),
                    resolver: None,
                };
                emit_one(&op, emitter, pack, ctx, emitted, on)?;
                sleep(*step_pause, opts);
            }
        }
        Op::DnsTunnel { domain, messages, step_pause } => {
            for i in 0..*messages {
                let op = Op::DnsQuery {
                    qname: format!("{}.{domain}", tunnel_label(i)),
                    qtype: "TXT".into(),
                    resolver: None,
                };
                emit_one(&op, emitter, pack, ctx, emitted, on)?;
                sleep(*step_pause, opts);
            }
        }
        _ => {}
    }
    Ok(())
}

/// One random benign event for steady-state noise.
fn noise_op(ctx: &mut RenderCtx) -> Op {
    let internal = |ctx: &mut RenderCtx| format!("10.10.{}.{}", ctx.rand_range(1, 40), ctx.rand_range(2, 250));
    match ctx.rand_range(0, 4) {
        0 => Op::FirewallBuilt {
            inside_ip: internal(ctx),
            inside_port: ctx.rand_range(1024, 65535) as u16,
            outside_ip: format!("203.0.113.{}", ctx.rand_range(2, 250)),
            outside_port: 443,
            conn: ctx.next_counter(),
        },
        1 => Op::NetTraffic {
            src: internal(ctx),
            dst: format!("140.82.{}.{}", ctx.rand_range(1, 250), ctx.rand_range(1, 250)),
            dport: 443,
            user: "m.zhang".into(),
            app: "ssl".into(),
            sent: ctx.rand_range(400, 9000) as u64,
            recv: ctx.rand_range(400, 90000) as u64,
        },
        2 => Op::WinLogonSuccess {
            host: "WS-FIN-07".into(),
            user: "l.wang".into(),
            src_ip: internal(ctx),
            logon_type: 3,
            ws: "WS-FIN-07".into(),
            sid: "S-1-5-21-1-2-3-1108".into(),
        },
        3 => Op::SshAcceptPassword {
            host: "srv-app01".into(),
            user: "deploy".into(),
            src_ip: internal(ctx),
            port: ctx.rand_range(40000, 60000) as u16,
        },
        _ => Op::LinuxLog {
            host: "srv-app01".into(),
            pri: 78,
            prog: "CRON[2201]".into(),
            msg: "(deploy) CMD (/usr/local/bin/healthcheck.sh)".into(),
        },
    }
}

/// One random web-server access or error event for steady web noise.
fn web_noise_op(ctx: &mut RenderCtx) -> Op {
    let ip = format!(
        "{}.{}.{}.{}",
        ctx.rand_range(11, 223),
        ctx.rand_range(0, 255),
        ctx.rand_range(0, 255),
        ctx.rand_range(1, 254)
    );
    if ctx.rand_range(0, 9) == 0 {
        let modules = ["core", "php", "proxy_fcgi", "rewrite", "ssl"];
        let levels = ["error", "warn", "notice"];
        let msgs = [
            "AH00124: Request exceeded the limit of 10 internal redirects",
            "AH01071: Got error 'Primary script unknown'",
            "AH00128: File does not exist",
            "AH02032: Hostname provided via SNI and hostname mismatch",
        ];
        Op::HttpError {
            client: ip,
            module: modules[ctx.rand_range(0, modules.len() as u32 - 1) as usize].into(),
            level: levels[ctx.rand_range(0, levels.len() as u32 - 1) as usize].into(),
            msg: msgs[ctx.rand_range(0, msgs.len() as u32 - 1) as usize].into(),
        }
    } else {
        let methods = ["GET", "GET", "GET", "POST", "PUT", "HEAD", "DELETE"];
        let uris = [
            "/", "/index.html", "/api/v1/users", "/login", "/static/app.js",
            "/favicon.ico", "/health", "/api/v1/orders", "/images/logo.png", "/search?q=x",
        ];
        let statuses = [200u16, 200, 200, 301, 304, 400, 401, 404, 500];
        let agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "Mozilla/5.0 (X11; Linux x86_64)",
            "curl/8.4.0",
            "python-requests/2.31.0",
        ];
        Op::HttpAccess {
            src: ip,
            user: "-".into(),
            method: methods[ctx.rand_range(0, methods.len() as u32 - 1) as usize].into(),
            uri: uris[ctx.rand_range(0, uris.len() as u32 - 1) as usize].into(),
            proto: "HTTP/1.1".into(),
            status: statuses[ctx.rand_range(0, statuses.len() as u32 - 1) as usize],
            bytes: ctx.rand_range(0, 90000) as u64,
            referer: "-".into(),
            agent: agents[ctx.rand_range(0, agents.len() as u32 - 1) as usize].into(),
        }
    }
}

/// Deterministic LCG step (fixed multiplier/increment); clean-room, not from
/// any specific PRNG implementation.
fn lcg_next(state: &mut u64) -> u64 {
    *state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    *state
}

/// Pronounceable pseudo-random domain label (~8-14 chars, alternating
/// consonant/vowel) for beacon-style DNS traffic. Same seed -> same sequence.
fn dga_label(lcg: &mut u64) -> String {
    const CONS: &[u8] = b"bcdfghjklmnpqrstvwxyz";
    const VOWEL: &[u8] = b"aeiou";
    let len = 8 + (lcg_next(lcg) % 7) as usize; // 8..=14
    let mut s = String::with_capacity(len);
    for i in 0..len {
        let set = if i % 2 == 0 { CONS } else { VOWEL };
        let c = set[(lcg_next(lcg) % set.len() as u64) as usize];
        s.push(c as char);
    }
    s
}

/// Per-message label: a counter plus fixed filler text, unpadded base32
/// (RFC4648 alphabet, hand-rolled, no '=' padding), kept to one DNS label
/// (<=63 chars). Clean-room encoding, not copied from any tool.
fn tunnel_label(i: u32) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bytes = i.to_be_bytes().to_vec();
    bytes.extend_from_slice(b"synthetic-lab-traffic-sample");
    let mut out = String::new();
    let mut bitbuf: u32 = 0;
    let mut bits = 0u32;
    for b in bytes {
        bitbuf = (bitbuf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((bitbuf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((bitbuf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out.truncate(63);
    out
}

/// A short one-line preview of a rendered event for the log tail / dry-run.
pub fn preview(r: &Rendered) -> String {
    let s = match r {
        Rendered::Line(l) => l.clone(),
        Rendered::Hec { sourcetype, event, .. } => format!("[{sourcetype}] {event}"),
        Rendered::Json(v) => v.to_string(),
        Rendered::Metric(samples) => samples
            .iter()
            .map(|(n, _, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join(" "),
        Rendered::Flow(b) => format!("<{} bytes netflow>", b.len()),
        Rendered::Skip => String::new(),
    };
    // Display-only: tabs/control chars (Snare's tab-separated Windows events)
    // move the real cursor but count as one TUI cell, leaving stale glyphs.
    let s: String = s
        .chars()
        .map(|c| if c == '\t' { ' ' } else { c })
        .filter(|c| !c.is_control())
        .collect();
    if s.chars().count() > 160 {
        s.chars().take(157).collect::<String>() + "..."
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dga_deterministic() {
        let gen = |seed: u64| {
            let mut lcg = seed;
            (0..12).map(|_| dga_label(&mut lcg)).collect::<Vec<_>>()
        };
        assert_eq!(gen(1337), gen(1337));
        assert_ne!(gen(1337), gen(42));
    }

    #[test]
    fn tunnel_labels_fit_dns_label_limit() {
        for i in 0..50 {
            assert!(tunnel_label(i).len() <= 63);
        }
    }
}
