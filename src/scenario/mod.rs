//! Scenario loading: built-in (embedded) scenarios + import from a YAML/JSON
//! file. Scenarios are data-driven and editable — `--scenario path.yaml` loads
//! any file with the same schema.

use crate::model::{Op, Scenario};
use anyhow::{anyhow, Context, Result};
use base64::Engine;

const APT: &str = include_str!("apt-intrusion.yaml");
const NOISE: &str = include_str!("noise.yaml");
const WEBLOG: &str = include_str!("weblog.yaml");
const ATOMIC: &str = include_str!("atomic-red-team.yaml");
const SECCONTENT: &str = include_str!("security-content.yaml");
const CALDERA: &str = include_str!("caldera.yaml");
const FLIGHTSIM_DNS: &str = include_str!("flightsim-dns.yaml");
const STEADY_METRICS: &str = include_str!("steady-metrics.yaml");

/// Names of the built-in scenarios.
pub fn builtins() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            "apt-intrusion",
            "9-stage MITRE-tagged intrusion (QRadar-verified)",
        ),
        ("noise", "steady-state benign background noise"),
        ("weblog", "steady-state Apache web access/error noise"),
        (
            "atomic-red-team",
            "per-technique Atomic Red Team mini-scenarios (MITRE-tagged)",
        ),
        (
            "security-content",
            "8-stage splunk/security_content detection-aligned scenario (MITRE-tagged)",
        ),
        (
            "caldera",
            "Caldera 'Ransack' adversary: discover -> collect -> stage -> exfil (MITRE-tagged)",
        ),
        (
            "flightsim-dns",
            "DNS telemetry: DGA beacon, DNS tunneling, periodic queries (MITRE-tagged)",
        ),
        (
            "steady-metrics",
            "steady-state metrics: fixed series, monotonic counters, random-walk gauges",
        ),
    ]
}

fn builtin_src(name: &str) -> Option<&'static str> {
    match name {
        "apt-intrusion" => Some(APT),
        "noise" => Some(NOISE),
        "weblog" => Some(WEBLOG),
        "atomic-red-team" => Some(ATOMIC),
        "security-content" => Some(SECCONTENT),
        "caldera" => Some(CALDERA),
        "flightsim-dns" => Some(FLIGHTSIM_DNS),
        "steady-metrics" => Some(STEADY_METRICS),
        _ => None,
    }
}

/// Load a scenario by built-in name or, if it looks like a path / isn't a
/// built-in, from a file (YAML or JSON).
pub fn load(name_or_path: &str) -> Result<Scenario> {
    let src: String = match builtin_src(name_or_path) {
        Some(s) => s.to_string(),
        None => std::fs::read_to_string(name_or_path).with_context(|| {
            format!("no built-in scenario '{name_or_path}' and cannot read it as a file")
        })?,
    };
    let mut sc: Scenario =
        serde_yaml::from_str(&src).with_context(|| format!("parsing scenario '{name_or_path}'"))?;
    expand_markers(&mut sc)?;
    Ok(sc)
}

/// Expand `%%PSENC%%<command>` markers in Windows process command lines into a
/// realistic `powershell.exe -nop -w hidden -enc <base64(utf-16-le)>` string,
/// so scenario authors keep the command readable in YAML.
fn expand_markers(sc: &mut Scenario) -> Result<()> {
    for stage in &mut sc.stages {
        for step in &mut stage.steps {
            if let Op::WinProcCreate { cmdline, .. } = &mut step.op {
                if let Some(inner) = cmdline.strip_prefix("%%PSENC%%") {
                    *cmdline = psenc(inner);
                }
            }
        }
    }
    Ok(())
}

fn psenc(inner: &str) -> String {
    let utf16: Vec<u8> = inner.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let b64 = base64::engine::general_purpose::STANDARD.encode(utf16);
    format!("powershell.exe -nop -w hidden -enc {b64}")
}

/// Total atomic-event estimate for a scenario (for progress/UI). Macros are
/// counted by their expansion size; single ops by `repeat`.
pub fn estimate_events(sc: &Scenario) -> u64 {
    estimate_events_filtered(sc, None)
}

/// Like [`estimate_events`], but only the stage selected by `--stage`.
pub fn estimate_events_filtered(sc: &Scenario, only: Option<u32>) -> u64 {
    let mut n = 0u64;
    for stage in &sc.stages {
        if only.is_some_and(|id| stage.id != id) {
            continue;
        }
        for step in &stage.steps {
            n += match &step.op {
                Op::PortSweep { ports, sweeps, .. } => {
                    crate::engine::sweep_port_count(ports) * (*sweeps as u64)
                }
                Op::PasswordSpray { users, rounds, .. } => users.len() as u64 * (*rounds as u64),
                Op::SshBrute { count, .. } => *count as u64,
                Op::Noise { count, .. } | Op::WebNoise { count, .. } => *count as u64,
                Op::DgaBeacon { count, .. } => *count as u64,
                Op::DnsTunnel { messages, .. } => *messages as u64,
                _ => step.repeat.max(1) as u64,
            };
        }
    }
    n
}

/// Semantic validation beyond serde parsing. `load` already rejects bad `do:`
/// variants, missing required fields and type errors (with line/column); this
/// catches the cross-field problems serde can't see. Returns human-readable
/// issues — empty means clean.
pub fn validate(sc: &Scenario) -> Vec<String> {
    let mut issues = Vec::new();
    if sc.name.trim().is_empty() {
        issues.push("scenario has an empty name".into());
    }
    if sc.stages.is_empty() {
        issues.push("scenario has no stages".into());
    }
    let mut seen_ids = std::collections::HashSet::new();
    for stage in &sc.stages {
        let at = format!("stage {} ({})", stage.id, stage.name);
        if !seen_ids.insert(stage.id) {
            issues.push(format!("{at}: duplicate stage id {}", stage.id));
        }
        for m in &stage.mitre {
            if !is_mitre(m) {
                issues.push(format!(
                    "{at}: mitre '{m}' is not an ATT&CK id (expected T#### or T####.###)"
                ));
            }
        }
        if stage.steps.is_empty() {
            issues.push(format!("{at}: has no steps"));
        }
        for (i, step) in stage.steps.iter().enumerate() {
            if let Some(msg) = macro_issue(&step.op) {
                issues.push(format!("{at} step {i}: {msg}"));
            }
        }
    }
    issues
}

/// ATT&CK technique id: `T` + >=4 digits, optional `.` + digit sub-technique.
fn is_mitre(m: &str) -> bool {
    let rest = match m.strip_prefix('T') {
        Some(r) => r,
        None => return false,
    };
    let (main, sub) = rest
        .split_once('.')
        .map_or((rest, None), |(a, b)| (a, Some(b)));
    let digits = |s: &str| s.len() >= 4 && s.chars().all(|c| c.is_ascii_digit());
    if !digits(main) {
        return false;
    }
    match sub {
        Some(s) => !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()),
        None => true,
    }
}

/// Sanity-check macro arguments that would otherwise expand to nothing or panic.
fn macro_issue(op: &Op) -> Option<String> {
    match op {
        Op::PortSweep { sweeps, .. } if *sweeps == 0 => {
            Some("port_sweep: sweeps must be >= 1".into())
        }
        Op::PasswordSpray { users, .. } if users.is_empty() => {
            Some("password_spray: users list is empty".into())
        }
        Op::PasswordSpray { rounds, .. } if *rounds == 0 => {
            Some("password_spray: rounds must be >= 1".into())
        }
        Op::SshBrute { count, .. } if *count == 0 => Some("ssh_brute: count must be >= 1".into()),
        Op::Noise { count, .. } if *count == 0 => Some("noise: count must be >= 1".into()),
        Op::WebNoise { count, .. } if *count == 0 => Some("web_noise: count must be >= 1".into()),
        Op::DgaBeacon { count, .. } if *count == 0 => Some("dga_beacon: count must be >= 1".into()),
        Op::DgaBeacon { tld, .. } if tld.trim().is_empty() => {
            Some("dga_beacon: tld is empty".into())
        }
        Op::DnsTunnel { messages, .. } if *messages == 0 => {
            Some("dns_tunnel: messages must be >= 1".into())
        }
        Op::DnsTunnel { domain, .. } if domain.trim().is_empty() => {
            Some("dns_tunnel: domain is empty".into())
        }
        _ => None,
    }
}

/// Cannot fail; used by callers that already validated the name.
#[allow(dead_code)]
pub fn must_load(name: &str) -> Scenario {
    load(name)
        .map_err(|e| anyhow!(e))
        .expect("built-in scenario")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Op;
    #[test]
    fn apt_loads_nine_stages() {
        let s = load("apt-intrusion").unwrap();
        assert_eq!(s.stages.len(), 9);
        assert!(estimate_events(&s) > 1000, "estimate too low");
    }

    #[test]
    fn port_sweep_estimate_matches_what_the_engine_emits() {
        let s = load("apt-intrusion").unwrap();
        let est = estimate_events_filtered(&s, Some(1));
        assert_eq!(est, 118 * 4, "stage 1 is 4 sweeps of the built-in port set");
        let mut stage = s.clone();
        stage.stages.retain(|st| st.id == 1);
        let pack = crate::render::get("qradar_dsm").unwrap();
        let report = crate::engine::run(
            &stage,
            &mut crate::emit::stubs::NullEmitter,
            pack.as_ref(),
            &crate::engine::RunOpts {
                speed: 1.0,
                dry_run: true,
                seed: 1,
                stage: Some(1),
                cancel: None,
            },
            |_| {},
        )
        .unwrap();
        assert_eq!(report.emitted, est);
        assert_eq!(report.skipped, 0);
    }
    #[test]
    fn steady_metrics_counter_is_monotonic() {
        use crate::model::Op;
        use crate::render::{
            metrics::{samples, Kind},
            RenderCtx,
        };
        let s = load("steady-metrics").unwrap();
        let op = &s.stages[0].steps[0].op;
        assert!(matches!(op, Op::NetTraffic { .. }));
        let mut ctx = RenderCtx::new(7);
        let mut prev = 0.0;
        for _ in 0..5 {
            let v = samples(op, &mut ctx)
                .iter()
                .find(|m| m.kind == Kind::Counter)
                .unwrap()
                .value;
            assert!(v > prev, "counter not increasing: {prev} -> {v}");
            prev = v;
        }
    }
    #[test]
    fn noise_loads() {
        assert!(load("noise").is_ok());
    }
    #[test]
    fn atomic_red_team_loads() {
        let s = load("atomic-red-team").unwrap();
        assert_eq!(s.stages.len(), 5);
        // every stage carries its ATT&CK T-ID
        assert!(s
            .stages
            .iter()
            .all(|st| st.mitre.iter().any(|m| m.starts_with('T'))));
    }
    #[test]
    fn security_content_loads() {
        let s = load("security-content").unwrap();
        assert_eq!(s.stages.len(), 8);
        // every stage carries its detection's ATT&CK T-ID
        assert!(s
            .stages
            .iter()
            .all(|st| st.mitre.iter().any(|m| m.starts_with('T'))));
    }
    #[test]
    fn psenc_expanded() {
        let s = load("apt-intrusion").unwrap();
        let ok = s.stages.iter().flat_map(|st| &st.steps).any(|st| {
            matches!(&st.op, Op::WinProcCreate { cmdline, .. }
                if cmdline.starts_with("powershell.exe -nop -w hidden -enc ") && !cmdline.contains("%%PSENC%%"))
        });
        assert!(ok, "no expanded -enc powershell found");
    }
    #[test]
    fn caldera_loads() {
        let s = load("caldera").unwrap();
        assert_eq!(s.stages.len(), 3);
        // every stage carries its ATT&CK T-ID
        assert!(s
            .stages
            .iter()
            .all(|st| st.mitre.iter().any(|m| m.starts_with('T'))));
    }
    #[test]
    fn unknown_scenario_errors() {
        assert!(load("does-not-exist-xyz").is_err());
    }
    #[test]
    fn flightsim_dns_loads() {
        let s = load("flightsim-dns").unwrap();
        assert!(!s.stages.is_empty());
        assert!(s
            .stages
            .iter()
            .all(|st| st.mitre.iter().any(|m| m.starts_with('T'))));
        assert!(estimate_events(&s) > 0);
    }

    #[test]
    fn all_builtins_validate_clean() {
        for (name, _) in builtins() {
            let s = load(name).unwrap();
            let issues = validate(&s);
            assert!(issues.is_empty(), "{name} has issues: {issues:?}");
        }
    }

    #[test]
    fn is_mitre_accepts_real_ids() {
        assert!(is_mitre("T1059"));
        assert!(is_mitre("T1059.001"));
        assert!(!is_mitre("T59")); // too short
        assert!(!is_mitre("1059")); // no T
        assert!(!is_mitre("TA0001")); // tactic id, not technique
        assert!(!is_mitre("T1059."));
    }

    #[test]
    fn bad_yaml_reports_issues() {
        // parses fine (valid variant + fields) but is semantically broken:
        // bogus mitre tag, empty users, and a zero-count macro.
        let src = r#"
name: bad
stages:
  - id: 1
    name: broken
    mitre: ["not-a-technique"]
    steps:
      - do: password_spray
        dst: dc01
        src_ip: 10.0.0.9
        ws: WS1
        users: []
        rounds: 0
  - id: 1
    name: dup-id
    steps:
      - do: ssh_brute
        host: h
        user: u
        src_ip: 1.2.3.4
        base_port: 22
        count: 0
"#;
        let sc: Scenario = serde_yaml::from_str(src).unwrap();
        let issues = validate(&sc);
        assert!(issues.iter().any(|i| i.contains("mitre")), "{issues:?}");
        assert!(
            issues.iter().any(|i| i.contains("users list is empty")),
            "{issues:?}"
        );
        assert!(
            issues.iter().any(|i| i.contains("duplicate stage id")),
            "{issues:?}"
        );
        assert!(
            issues.iter().any(|i| i.contains("count must be")),
            "{issues:?}"
        );
    }

    #[test]
    fn invalid_op_variant_fails_to_parse() {
        let src =
            "name: x\nstages:\n  - id: 1\n    name: s\n    steps:\n      - do: not_a_real_op\n";
        assert!(serde_yaml::from_str::<Scenario>(src).is_err());
    }
}
