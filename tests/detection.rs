// Hisn - ransomware early warning and response
// Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
// Licensed under the MIT License. See LICENSE in the project root.

//! End to end: the safe simulator attacks a watched temporary folder and the
//! engine must reach a critical alert within a few seconds.

use hisn::engine::EngineConfig;
use hisn::event::{ChannelSink, EventKind, Severity};
use hisn::simulate::{self, SimOptions};
use hisn::watch::{Monitor, MonitorOptions};
use std::process::Command;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

#[test]
fn simulator_attack_is_detected_in_process() {
    let tmp = tempfile::tempdir().unwrap();
    let victim = hisn::paths::absolute(&tmp.path().join("victim"));
    let opts = SimOptions {
        files: 12,
        pace: Duration::from_millis(40),
        quiet: true,
        ..Default::default()
    };
    simulate::prepare(&victim, &opts).unwrap();

    let (tx, rx) = channel();
    let mon_opts = MonitorOptions {
        engine: EngineConfig {
            attribution: false,
            ..Default::default()
        },
        proc_scan: false,
        baseline_limit: 100,
        ..Default::default()
    };
    let mut mon = Monitor::start(
        std::slice::from_ref(&victim),
        mon_opts,
        Box::new(ChannelSink(tx)),
    )
    .unwrap();
    mon.pump(Duration::from_millis(400));

    let target = victim.clone();
    let started = Instant::now();
    let attacker = std::thread::spawn(move || simulate::run(&target, &opts, None).unwrap());

    let mut critical_after = None;
    while started.elapsed() < Duration::from_secs(15) {
        mon.pump(Duration::from_millis(100));
        while let Ok(ev) = rx.try_recv() {
            if ev.kind == EventKind::Alert && ev.severity == Severity::Critical {
                critical_after.get_or_insert(started.elapsed());
            }
        }
        if critical_after.is_some() && attacker.is_finished() {
            break;
        }
    }
    let report = attacker.join().unwrap();
    let stats = mon.finish();
    assert_eq!(report.encrypted.len(), 12);
    let after = critical_after.expect("no critical alert was raised");
    assert!(after < Duration::from_secs(5), "critical after {after:?}");
    assert!(stats.peak_score >= 100);
    assert!(stats.signals >= 3);
}

#[test]
fn demo_command_detects_attack() {
    let out = Command::new(env!("CARGO_BIN_EXE_hisn"))
        .args([
            "--color",
            "never",
            "demo",
            "--no-canary",
            "--respond",
            "alert",
            "--files",
            "8",
            "--pace-ms",
            "40",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "demo failed:\n{text}");
    assert!(text.contains("CRITICAL ALERT"), "{text}");
    assert!(text.contains("DEMO SUMMARY"));
    assert!(!text.contains('\u{1b}'), "colour codes with --color never");
}

#[test]
fn simulate_command_refuses_real_files() {
    let tmp = tempfile::tempdir().unwrap();
    let precious = tmp.path().join("thesis.docx");
    std::fs::write(&precious, b"years of work").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_hisn"))
        .args(["--color", "never", "simulate", "--dir"])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("refusing to run"));
    assert_eq!(std::fs::read(&precious).unwrap(), b"years of work");
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
}
