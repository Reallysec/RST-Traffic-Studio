mod cli;
mod emit;
mod engine;
mod menu;
mod model;
mod ot;
mod render;
mod runner;
mod scenario;

use anyhow::{anyhow, bail, Result};
use clap::Parser;
use cli::{Cli, Command, OtArgs, RunArgs};
use engine::RunOpts;
use std::time::Duration;

fn main() {
    if let Err(e) = real_main() {
        eprintln!("\x1b[31merror:\x1b[0m {e:#}");
        std::process::exit(1);
    }
}

fn real_main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        None | Some(Command::Menu) => menu::run(),
        Some(Command::List) => list(),
        Some(Command::Run(args)) => run(args),
        Some(Command::TestConnection(args)) => {
            let cfg = args.to_config();
            let emitter = emit::build(&cfg)?;
            match emitter.test() {
                Ok(msg) => {
                    println!("\x1b[32mOK\x1b[0m {msg}");
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        Some(Command::Ot(args)) => ot_run(args),
    }
}

fn ot_run(args: OtArgs) -> Result<()> {
    let opts = ot::OtOpts {
        tick: Duration::from_secs_f64(args.tick),
        duration: args.duration.map(Duration::from_secs),
        seed: args.seed,
        verbose: args.verbose,
        tui: args.tui,
    };
    ot::run(args.protocol, &args.bind, args.port, &opts)
}

fn list() -> Result<()> {
    println!("scenarios:");
    for (name, desc) in scenario::builtins() {
        println!("  {name:<16} {desc}");
    }
    println!("\ntargets (dedicated): qradar(syslog)  splunk(HEC)  elastic(bulk)  prometheus(remote-write)  zabbix(trapper)  mqtt(publish)  kafka(produce)  netflow(v5/UDP)  ipfix(v10/UDP)  snmp(v2c trap)  dns(A/TXT queries)
targets (generic):   syslog(any SIEM)  http(JSON intake)  stdout  file");
    println!("format-packs: {}", render::ALL.join("  "));
    println!("ot endpoints: modbus(TCP slave, drifting registers)  dnp3(TCP outstation, drifting points)  opc-ua(server, drifting variable nodes)  iec104(TCP server, drifting measured values)");
    println!("\nexamples:");
    println!("  rst-traffic                                       # interactive menu (or: rst-traffic menu)");
    println!(
        "  rst-traffic run --dry-run                         # preview apt-intrusion as QRadar DSM"
    );
    println!("  rst-traffic run --target qradar --host 172.19.170.10 --tui");
    println!(
        "  rst-traffic run --target splunk --url https://splunk:8088 --token <hec> --insecure"
    );
    println!(
        "  rst-traffic run  --target prometheus --url http://prom:9090/api/v1/write --pack metrics"
    );
    println!("  rst-traffic run  --target zabbix --host zbx --port 10051 --pack metrics");
    println!(
        "  rst-traffic test --target qradar --url https://172.19.170.10 --token <sec> --insecure"
    );
    println!("  rst-traffic ot --protocol modbus --port 502 --tick 2 --verbose   # Modbus TCP slave (mbpoll to verify)");
    println!("  rst-traffic ot --protocol opc-ua --port 4840 --tick 2 --verbose  # OPC-UA server (UaExpert / opc.tcp://host:4840/ to verify)");
    Ok(())
}

fn run(args: RunArgs) -> Result<()> {
    if args.validate {
        return validate_scenario(&args);
    }
    if !args.speed.is_finite() || args.speed <= 0.0 {
        bail!(
            "--speed must be a finite number greater than 0 (got {})",
            args.speed
        );
    }
    let sc = scenario::load(&args.scenario)?;
    if let Some(id) = args.stage {
        if !sc.stages.iter().any(|s| s.id == id) {
            let ids = sc
                .stages
                .iter()
                .map(|s| s.id.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            bail!(
                "stage {id} is not in scenario '{}' (stage ids: {ids})",
                sc.name
            );
        }
    }
    let cfg = args.target.to_config();

    // Choose the format-pack: explicit override, else the target's default.
    let pack_id = args
        .pack
        .clone()
        .unwrap_or_else(|| emit::default_pack(cfg.kind).to_string());
    let pack = render::get(&pack_id).ok_or_else(|| anyhow!("unknown format-pack '{pack_id}'"))?;
    if let Some(why) = emit::mismatch_reason(cfg.kind, &pack_id) {
        if args.dry_run {
            eprintln!("\x1b[33mwarning:\x1b[0m {why}");
            eprintln!(
                "dry-run will still print the rendered events; a live run stops before sending."
            );
        } else {
            bail!("{why}");
        }
    }

    let opts = RunOpts {
        speed: args.speed,
        dry_run: args.dry_run,
        seed: args.seed,
        stage: args.stage,
        cancel: None,
    };

    if args.dry_run {
        eprintln!("dry-run: rendering the wire text only; nothing is sent");
        if matches!(cfg.kind, emit::TargetKind::File) {
            let path = cfg.url.as_deref().unwrap_or("(no path)");
            eprintln!("dry-run: {path} will not be created or changed");
        }
    }

    // Dry-run never opens a connection.
    let mut emitter: Box<dyn emit::Emitter> = if args.dry_run {
        Box::new(emit::stubs::NullEmitter)
    } else {
        emit::build(&cfg)?
    };

    let report = if args.tui {
        runner::run_tui(&sc, emitter.as_mut(), pack.as_ref(), &opts)?
    } else {
        runner::run_plain(&sc, emitter.as_mut(), pack.as_ref(), &opts)?
    };

    if !args.tui {
        let mode = if args.dry_run { "dry-run" } else { "sent" };
        if report.skipped > 0 {
            eprintln!(
                "done: {} events ({mode}, {} skipped with no representation in this pack)",
                report.emitted, report.skipped
            );
        } else {
            eprintln!("done: {} events ({mode})", report.emitted);
        }
        if !args.dry_run && matches!(cfg.kind, emit::TargetKind::File) {
            if let Some(path) = &cfg.url {
                eprintln!("saved: {path}");
            }
        }
    }
    Ok(())
}

/// `run --validate`: parse the scenario (serde reports variant/field/line errors
/// via `load`), then run semantic checks. Non-zero exit if anything is wrong.
fn validate_scenario(args: &RunArgs) -> Result<()> {
    let sc = scenario::load(&args.scenario)?;
    let mut issues = scenario::validate(&sc);
    if let Some(p) = &args.pack {
        if render::get(p).is_none() {
            issues.push(format!(
                "unknown format-pack '{p}' (see `rst-traffic list`)"
            ));
        }
    }
    if let Some(id) = args.stage {
        if !sc.stages.iter().any(|s| s.id == id) {
            let ids = sc
                .stages
                .iter()
                .map(|s| s.id.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            issues.push(format!(
                "stage {id} is not in this scenario (stage ids: {ids})"
            ));
        }
    }
    if issues.is_empty() {
        let shown = if args.stage.is_some() {
            sc.stages
                .iter()
                .filter(|s| args.stage == Some(s.id))
                .count()
        } else {
            sc.stages.len()
        };
        println!(
            "\x1b[32mOK\x1b[0m {} — {} stage(s), {} event(s), no issues",
            sc.name,
            shown,
            match args.stage {
                Some(id) => scenario::estimate_events_filtered(&sc, Some(id)),
                None => scenario::estimate_events(&sc),
            }
        );
        Ok(())
    } else {
        for i in &issues {
            eprintln!("\x1b[31m•\x1b[0m {i}");
        }
        Err(anyhow!(
            "{} validation issue(s) in '{}'",
            issues.len(),
            args.scenario
        ))
    }
}
