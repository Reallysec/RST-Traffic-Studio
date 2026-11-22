mod cli;
mod emit;
mod engine;
mod menu;
mod model;
mod ot;
mod render;
mod runner;
mod scenario;

use anyhow::{anyhow, Result};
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
    println!("  rst-traffic run --dry-run                         # preview apt-intrusion as QRadar DSM");
    println!("  rst-traffic run --target qradar --host 172.19.170.10 --tui");
    println!("  rst-traffic run --target splunk --url https://splunk:8088 --token <hec> --insecure");
    println!("  rst-traffic run  --target prometheus --url http://prom:9090/api/v1/write --pack metrics");
    println!("  rst-traffic run  --target zabbix --host zbx --port 10051 --pack metrics");
    println!("  rst-traffic test --target qradar --url https://172.19.170.10 --token <sec> --insecure");
    println!("  rst-traffic ot --protocol modbus --port 502 --tick 2 --verbose   # Modbus TCP slave (mbpoll to verify)");
    println!("  rst-traffic ot --protocol opc-ua --port 4840 --tick 2 --verbose  # OPC-UA server (UaExpert / opc.tcp://host:4840/ to verify)");
    Ok(())
}

fn run(args: RunArgs) -> Result<()> {
    if args.validate {
        return validate_scenario(&args);
    }
    let sc = scenario::load(&args.scenario)?;
    let cfg = args.target.to_config();

    // Choose the format-pack: explicit override, else the target's default.
    let pack_id = args
        .pack
        .clone()
        .unwrap_or_else(|| emit::default_pack(cfg.kind).to_string());
    let pack = render::get(&pack_id).ok_or_else(|| anyhow!("unknown format-pack '{pack_id}'"))?;

    let opts = RunOpts {
        speed: args.speed,
        dry_run: args.dry_run,
        seed: args.seed,
        stage: args.stage,
    };

    // Dry-run never opens a connection.
    let mut emitter: Box<dyn emit::Emitter> = if args.dry_run {
        Box::new(emit::stubs::NullEmitter)
    } else {
        emit::build(&cfg)?
    };

    let n = if args.tui {
        runner::run_tui(&sc, emitter.as_mut(), pack.as_ref(), &opts)?
    } else {
        runner::run_plain(&sc, emitter.as_mut(), pack.as_ref(), &opts)?
    };

    if !args.tui {
        eprintln!("done: {n} events ({})", if args.dry_run { "dry-run" } else { "sent" });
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
            issues.push(format!("unknown format-pack '{p}' (see `rst-traffic list`)"));
        }
    }
    if issues.is_empty() {
        println!(
            "\x1b[32mOK\x1b[0m {} — {} stage(s), {} event(s), no issues",
            sc.name,
            sc.stages.len(),
            scenario::estimate_events(&sc)
        );
        Ok(())
    } else {
        for i in &issues {
            eprintln!("\x1b[31m•\x1b[0m {i}");
        }
        Err(anyhow!("{} validation issue(s) in '{}'", issues.len(), args.scenario))
    }
}
