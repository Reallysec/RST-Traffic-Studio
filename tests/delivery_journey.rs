//! End-to-end checks for the core lab journey: preview the real wire text,
//! refuse a run that would report success without delivering, save to a file
//! and read it back, and surface an HTTP rejection instead of "events sent".
//!
//! The binary is the real `rst-traffic`. HTTP uses a loopback stand-in; file
//! and dry-run touch only a temp directory.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::mpsc;
use std::time::Duration;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rst-traffic"))
}

fn output(args: &[&str]) -> Output {
    bin().args(args).output().expect("spawn rst-traffic")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn tiny_scenario(dir: &Path) -> PathBuf {
    let path = dir.join("tiny.yaml");
    std::fs::write(
        &path,
        r#"
name: tiny
description: two events for the delivery journey
stages:
  - id: 3
    name: only
    steps:
      - do: firewall_deny
        src: 203.0.113.50
        dst: 10.1.1.9
        dport: 22
        sport: 40000
      - do: win_logon_fail
        host: DC01
        user: bob
        src_ip: 203.0.113.50
        ws: WS-1
"#,
    )
    .unwrap();
    path
}

fn workdir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rst-traffic-journey-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct HttpHit {
    body: String,
}

fn serve_status(status: &str) -> (u16, mpsc::Receiver<HttpHit>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    let status = status.to_string();
    std::thread::spawn(move || {
        let Ok((mut sock, _)) = listener.accept() else {
            return;
        };
        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = [0u8; 16384];
        let mut got = Vec::new();
        loop {
            match sock.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    got.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&got);
                    if let Some(header_end) = text.find("\r\n\r\n") {
                        let head = text[..header_end].to_ascii_lowercase();
                        let len = head
                            .split("content-length:")
                            .nth(1)
                            .and_then(|s| s.trim().split(|c: char| !c.is_ascii_digit()).next())
                            .and_then(|s| s.parse::<usize>().ok())
                            .unwrap_or(0);
                        if got.len() >= header_end + 4 + len {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let raw = String::from_utf8_lossy(&got).into_owned();
        let body = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        let _ = tx.send(HttpHit { body });
        let resp = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = sock.write_all(resp.as_bytes());
    });
    (port, rx)
}

#[test]
fn dry_run_prints_the_full_wire_text() {
    let dir = workdir();
    let scenario = tiny_scenario(&dir);
    let out = output(&[
        "run",
        "--scenario",
        scenario.to_str().unwrap(),
        "--dry-run",
        "--pack",
        "qradar_dsm",
    ]);
    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "stderr:\n{stderr}");
    assert!(stdout.contains("203.0.113.50/40000"), "{stdout}");
    assert!(
        stdout.contains("MSWinEventLog\t1\tSecurity\t"),
        "dry-run dropped the Snare tabs:\n{stdout}"
    );
    let win = stdout
        .lines()
        .find(|l| l.contains("MSWinEventLog"))
        .unwrap();
    assert!(win.chars().count() > 160, "truncated: {win}");
    assert!(stderr.contains("done:"), "{stderr}");
    assert!(stderr.contains("dry-run"), "{stderr}");
    assert!(
        !stderr.contains("events sent"),
        "dry-run claimed a send:\n{stderr}"
    );
}

#[test]
fn missing_stage_and_bad_speed_fail_before_a_success_line() {
    let stage = output(&["run", "--dry-run", "--stage", "99"]);
    let stderr = text(&stage.stderr);
    assert!(!stage.status.success(), "{stderr}");
    assert!(stderr.contains("stage 99"), "{stderr}");
    assert!(!stderr.contains("done:"), "{stderr}");

    let speed = output(&["run", "--dry-run", "--speed", "0"]);
    let stderr = text(&speed.stderr);
    assert!(!speed.status.success(), "{stderr}");
    assert!(stderr.to_lowercase().contains("speed"), "{stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert!(!stderr.contains("done:"), "{stderr}");

    let neg = output(&["run", "--dry-run", "--speed", "-2"]);
    assert!(!neg.status.success(), "{}", text(&neg.stderr));
}

#[test]
fn file_save_can_be_reopened_and_a_second_run_warns_it_appends() {
    let dir = workdir();
    let scenario = tiny_scenario(&dir);
    let path = dir.join("chain.log");
    let path_s = path.to_str().unwrap();
    let scenario_s = scenario.to_str().unwrap();
    let first = output(&[
        "run",
        "--scenario",
        scenario_s,
        "--target",
        "file",
        "--url",
        path_s,
        "--pack",
        "qradar_dsm",
        "--speed",
        "1000",
    ]);
    let err1 = text(&first.stderr);
    assert!(first.status.success(), "{err1}");
    assert!(err1.contains("events sent"), "{err1}");
    assert!(err1.contains("done:"), "{err1}");
    assert!(err1.contains("saved:"), "{err1}");
    assert!(!err1.contains("appending"), "{err1}");
    let saved = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<_> = saved.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 2, "{saved}");
    assert!(saved.contains("MSWinEventLog\t1\tSecurity\t"), "{saved}");
    assert!(saved.contains("10.1.1.9"), "{saved}");

    let second = output(&[
        "run",
        "--scenario",
        scenario_s,
        "--target",
        "file",
        "--url",
        path_s,
        "--pack",
        "qradar_dsm",
        "--speed",
        "1000",
    ]);
    let err2 = text(&second.stderr);
    assert!(second.status.success(), "{err2}");
    assert!(err2.contains("appending"), "{err2}");
    assert!(err2.contains("not only this run"), "{err2}");
    let again = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        again.lines().filter(|l| !l.is_empty()).count(),
        4,
        "{again}"
    );
}

#[test]
fn dry_run_does_not_create_the_output_file() {
    let dir = workdir();
    let scenario = tiny_scenario(&dir);
    let path = dir.join("not-written.log");
    let out = output(&[
        "run",
        "--scenario",
        scenario.to_str().unwrap(),
        "--target",
        "file",
        "--url",
        path.to_str().unwrap(),
        "--dry-run",
    ]);
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(stderr.contains("will not be created"), "{stderr}");
    assert!(!path.exists(), "dry-run created {}", path.display());
}

#[test]
fn incompatible_pack_is_not_a_successful_empty_file() {
    let dir = workdir();
    let scenario = tiny_scenario(&dir);
    let path = dir.join("flows.log");
    let out = output(&[
        "run",
        "--scenario",
        scenario.to_str().unwrap(),
        "--target",
        "file",
        "--url",
        path.to_str().unwrap(),
        "--pack",
        "netflow",
    ]);
    let stderr = text(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("cannot deliver"), "{stderr}");
    assert!(!stderr.contains("done:"), "{stderr}");
    assert!(
        !path.exists(),
        "rejected run still created {}",
        path.display()
    );

    let dns = output(&[
        "run",
        "--scenario",
        scenario.to_str().unwrap(),
        "--dry-run",
        "--pack",
        "dns",
    ]);
    let stderr = text(&dns.stderr);
    assert!(!dns.status.success(), "{stderr}");
    assert!(stderr.contains("nothing delivered"), "{stderr}");
    assert!(!stderr.contains("done:"), "{stderr}");
}

#[test]
fn http_rejection_is_not_reported_as_sent_and_success_is_rereadable() {
    let dir = workdir();
    let scenario = tiny_scenario(&dir);
    let scenario_s = scenario.to_str().unwrap();

    let (port, rx) = serve_status("500 Internal Server Error");
    let failed = output(&[
        "run",
        "--scenario",
        scenario_s,
        "--target",
        "http",
        "--url",
        &format!("http://127.0.0.1:{port}/in"),
        "--pack",
        "qradar_dsm",
        "--speed",
        "1000",
    ]);
    let err = text(&failed.stderr);
    assert!(!failed.status.success(), "{err}");
    assert!(err.contains("500"), "{err}");
    assert!(err.contains("not delivered"), "{err}");
    assert!(
        !err.contains("events sent"),
        "failure still said sent:\n{err}"
    );
    assert!(!err.contains("done:"), "{err}");
    let hit = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("server got nothing");
    assert!(hit.body.contains("10.1.1.9"), "body: {}", hit.body);

    let (port, rx) = serve_status("200 OK");
    let ok = output(&[
        "run",
        "--scenario",
        scenario_s,
        "--target",
        "http",
        "--url",
        &format!("http://127.0.0.1:{port}/in"),
        "--pack",
        "qradar_dsm",
        "--speed",
        "1000",
    ]);
    let err = text(&ok.stderr);
    assert!(ok.status.success(), "{err}");
    assert!(err.contains("events sent"), "{err}");
    assert!(err.contains("done: 2 events (sent)"), "{err}");
    let hit = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("server got nothing");
    assert!(hit.body.contains("203.0.113.50/40000"), "{}", hit.body);
    assert!(
        hit.body.contains("MSWinEventLog\t1\tSecurity\t"),
        "{}",
        hit.body
    );
    assert_eq!(
        hit.body.lines().filter(|l| !l.is_empty()).count(),
        2,
        "{}",
        hit.body
    );
}
