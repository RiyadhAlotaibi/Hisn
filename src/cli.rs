// Hisn - ransomware early warning and response
// Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
// Licensed under the MIT License. See LICENSE in the project root.

//! Command line interface.

use crate::canary::{self, Manifest};
use crate::engine::EngineConfig;
use crate::event::{read_jsonl, JsonlSink, MultiSink, Severity, Sink};
use crate::paths;
use crate::report;
use crate::respond::ResponseMode;
use crate::simulate::{self, SimOptions};
use crate::ui::{self, ColorChoice};
use crate::watch::{Monitor, MonitorOptions};
use clap::{Args, Parser, Subcommand};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Parser, Debug)]
#[command(
    name = "hisn",
    version,
    about = "Hisn - ransomware early warning and response",
    long_about = "Hisn watches your folders for ransomware behaviour (canary files, entropy spikes, \
ransom notes, extension and header changes, bursts of rewrites and backup-destroying commands), \
attributes it to a process where possible, and can suspend or kill that process."
)]
pub struct Cli {
    /// When to use colours in terminal output.
    #[arg(long, value_enum, default_value_t = ColorChoice::Auto, global = true)]
    pub color: ColorChoice,

    #[command(subcommand)]
    pub command: Cmd,
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// Watch folders and respond to ransomware behaviour.
    Watch(WatchArgs),
    /// Plant, list or remove canary (decoy) files.
    Canary {
        #[command(subcommand)]
        action: CanaryCmd,
    },
    /// Run the safe ransomware simulator in an empty or new folder.
    Simulate(SimArgs),
    /// Watch a temporary folder, attack it with the simulator, show detection.
    Demo(DemoArgs),
    /// Build an HTML incident report from a JSONL event log.
    Report(ReportArgs),
}

#[derive(Args, Debug, Clone)]
pub struct DetectionArgs {
    /// Response when the score reaches critical.
    #[arg(long, value_enum, default_value_t = ResponseMode::Alert)]
    pub respond: ResponseMode,
    /// Append every event to this JSONL file.
    #[arg(long, value_name = "FILE")]
    pub log: Option<PathBuf>,
    /// Length of the scoring window in seconds.
    #[arg(long, default_value_t = 10)]
    pub window_secs: u64,
    /// Score that counts as critical (responses only happen at or above it).
    #[arg(long, default_value_t = 100)]
    pub critical: u32,
    /// Distinct files changed inside one window that count as a burst.
    #[arg(long, default_value_t = 15)]
    pub burst: usize,
    /// Do not ask the OS which process has an affected file open.
    #[arg(long)]
    pub no_attribution: bool,
    /// Do not poll running processes for backup-destroying commands.
    #[arg(long)]
    pub no_proc_scan: bool,
    /// Files to sample up front for the entropy baseline (0 disables).
    #[arg(long, default_value_t = 2000)]
    pub baseline_limit: usize,
    /// Also print informational events.
    #[arg(long, short)]
    pub verbose: bool,
}

impl DetectionArgs {
    fn engine_config(&self, respond: ResponseMode, ignore: Vec<PathBuf>) -> EngineConfig {
        let critical = self.critical.max(3);
        EngineConfig {
            window: Duration::from_secs(self.window_secs.max(1)),
            medium: critical * 3 / 10,
            high: critical * 6 / 10,
            critical,
            burst_threshold: self.burst.max(2),
            respond,
            attribution: !self.no_attribution,
            ignore,
        }
    }
}

#[derive(Args, Debug)]
pub struct WatchArgs {
    /// Folders to watch. Defaults to Documents, Desktop and Pictures.
    #[arg(value_name = "DIR")]
    pub dirs: Vec<PathBuf>,
    #[command(flatten)]
    pub detection: DetectionArgs,
    /// Canary manifest to load.
    #[arg(long, value_name = "FILE")]
    pub manifest: Option<PathBuf>,
    /// Stop after this many seconds (default: run until Ctrl+C).
    #[arg(long, value_name = "SECS")]
    pub duration: Option<u64>,
}

#[derive(Subcommand, Debug)]
pub enum CanaryCmd {
    /// Plant canaries in folders (defaults: Documents, Desktop, Pictures).
    Plant {
        #[arg(value_name = "DIR")]
        dirs: Vec<PathBuf>,
        #[arg(long, value_name = "FILE")]
        manifest: Option<PathBuf>,
    },
    /// Remove the canaries recorded in the manifest, and nothing else.
    Remove {
        #[arg(long, value_name = "FILE")]
        manifest: Option<PathBuf>,
        /// Also delete canaries whose content changed.
        #[arg(long)]
        force: bool,
    },
    /// List planted canaries and whether they are intact.
    List {
        #[arg(long, value_name = "FILE")]
        manifest: Option<PathBuf>,
    },
}

#[derive(Args, Debug)]
pub struct SimArgs {
    /// Target folder. Must be new, empty, or previously prepared by the simulator.
    #[arg(long, value_name = "DIR")]
    pub dir: PathBuf,
    /// Number of sample files to generate.
    #[arg(long, default_value_t = 24)]
    pub files: usize,
    /// Milliseconds spent encrypting each file (the file stays open meanwhile).
    #[arg(long, default_value_t = 150)]
    pub pace_ms: u64,
    /// Wait before the attack starts.
    #[arg(long, default_value_t = 0)]
    pub start_delay_ms: u64,
    /// Seed for sample content and the keystream.
    #[arg(long, default_value_t = 0x4849_534E)]
    pub seed: u64,
    /// Canary manifest whose unmodified canaries in the folder may also be hit.
    #[arg(long, value_name = "FILE")]
    pub canary_manifest: Option<PathBuf>,
    /// Only generate the sample files, do not encrypt.
    #[arg(long)]
    pub prepare_only: bool,
    #[arg(long, short)]
    pub quiet: bool,
}

#[derive(Args, Debug)]
pub struct DemoArgs {
    /// Response used in the demo. It can only ever target the simulator
    /// process the demo starts.
    #[arg(long, value_enum, default_value_t = ResponseMode::Kill)]
    pub respond: ResponseMode,
    /// Do not plant canaries (shows the behaviour heuristics alone).
    #[arg(long)]
    pub no_canary: bool,
    #[arg(long, default_value_t = 24)]
    pub files: usize,
    #[arg(long, default_value_t = 150)]
    pub pace_ms: u64,
    /// Write the event log here (default: inside the temporary demo folder).
    #[arg(long, value_name = "FILE")]
    pub log: Option<PathBuf>,
    /// Write an HTML incident report here.
    #[arg(long, value_name = "FILE")]
    pub html: Option<PathBuf>,
    /// Keep the temporary demo folder afterwards.
    #[arg(long)]
    pub keep: bool,
}

#[derive(Args, Debug)]
pub struct ReportArgs {
    /// JSONL log written by `hisn watch --log` or `hisn demo --log`.
    pub log: PathBuf,
    /// Output HTML file.
    #[arg(long, value_name = "FILE")]
    pub html: PathBuf,
    #[arg(long, default_value = "Ransomware activity report")]
    pub title: String,
}

/// Parse arguments and run. Returns the process exit code.
pub fn run() -> i32 {
    let cli = Cli::parse();
    ui::init(cli.color);
    let result = match cli.command {
        Cmd::Watch(a) => cmd_watch(a),
        Cmd::Canary { action } => cmd_canary(action),
        Cmd::Simulate(a) => cmd_simulate(a),
        Cmd::Demo(a) => cmd_demo(a),
        Cmd::Report(a) => cmd_report(a),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            ui::error(&e);
            2
        }
    }
}

fn sinks(log: Option<&Path>, verbose: bool) -> Result<MultiSink, String> {
    let mut v: Vec<Box<dyn Sink>> = vec![Box::new(ui::TerminalSink { verbose })];
    if let Some(p) = log {
        v.push(Box::new(JsonlSink::create(p).map_err(|e| {
            format!("cannot open log {}: {e}", p.display())
        })?));
    }
    Ok(MultiSink(v))
}

fn cmd_watch(a: WatchArgs) -> Result<i32, String> {
    let dirs: Vec<PathBuf> = if a.dirs.is_empty() {
        paths::default_watch_dirs()
    } else {
        a.dirs.iter().map(|d| paths::absolute(d)).collect()
    };
    if dirs.is_empty() {
        return Err("no folders to watch, pass one or more DIR arguments".into());
    }
    for d in &dirs {
        if !d.is_dir() {
            return Err(format!("not a directory: {}", d.display()));
        }
    }
    let manifest_path = a.manifest.clone().unwrap_or_else(paths::default_manifest);
    let manifest = Manifest::load(&manifest_path)
        .map_err(|e| format!("cannot read manifest {}: {e}", manifest_path.display()))?;
    let canaries = manifest.keys();

    let mut ignore = vec![manifest_path.clone()];
    if let Some(l) = &a.detection.log {
        ignore.push(l.clone());
    }
    let det = &a.detection;
    let opts = MonitorOptions {
        engine: det.engine_config(det.respond, ignore),
        proc_scan: !det.no_proc_scan,
        baseline_limit: det.baseline_limit,
        canaries,
        ..Default::default()
    };

    ui::banner("watch");
    for d in &dirs {
        ui::kv("watching", &d.display().to_string());
    }
    ui::kv("respond", det.respond.as_str());
    ui::kv(
        "canaries",
        &format!(
            "{} (manifest {})",
            manifest.canaries.len(),
            manifest_path.display()
        ),
    );
    if let Some(l) = &det.log {
        ui::kv("log", &l.display().to_string());
    }
    if manifest.canaries.is_empty() {
        ui::note("tip: `hisn canary plant` adds decoy files for the strongest signal");
    }
    if det.respond != ResponseMode::Alert {
        ui::warn(&format!(
            "response mode {}: attributed processes are acted on at critical score",
            det.respond.as_str()
        ));
    }
    println!();

    let sink = sinks(det.log.as_deref(), det.verbose)?;
    let mut mon = Monitor::start(&dirs, opts, Box::new(sink))?;
    let deadline = a.duration.map(|s| Instant::now() + Duration::from_secs(s));
    loop {
        mon.pump(Duration::from_millis(500));
        if deadline.is_some_and(|d| Instant::now() >= d) {
            break;
        }
    }
    let stats = mon.finish();
    Ok(if stats.peak_level == Some(Severity::Critical) {
        3
    } else {
        0
    })
}

fn cmd_canary(action: CanaryCmd) -> Result<i32, String> {
    match action {
        CanaryCmd::Plant { dirs, manifest } => {
            let dirs = if dirs.is_empty() {
                paths::default_watch_dirs()
            } else {
                dirs
            };
            if dirs.is_empty() {
                return Err("no folders given".into());
            }
            let m = manifest.unwrap_or_else(paths::default_manifest);
            let r = canary::plant(&dirs, &m).map_err(|e| e.to_string())?;
            ui::banner("canary plant");
            for p in &r.planted {
                ui::note(&format!("planted {}", p.display()));
            }
            for p in &r.skipped_existing {
                ui::warn(&format!("skipped, a file already exists: {}", p.display()));
            }
            ui::kv("manifest", &m.display().to_string());
            Ok(0)
        }
        CanaryCmd::Remove { manifest, force } => {
            let m = manifest.unwrap_or_else(paths::default_manifest);
            let r = canary::remove(&m, force).map_err(|e| e.to_string())?;
            ui::banner("canary remove");
            for p in &r.removed {
                ui::note(&format!("removed {}", p.display()));
            }
            for p in &r.already_gone {
                ui::note(&format!("already gone {}", p.display()));
            }
            for p in &r.kept_modified {
                ui::warn(&format!(
                    "kept, content changed since planting (use --force): {}",
                    p.display()
                ));
            }
            Ok(0)
        }
        CanaryCmd::List { manifest } => {
            let m = manifest.unwrap_or_else(paths::default_manifest);
            let man = Manifest::load(&m).map_err(|e| e.to_string())?;
            ui::banner("canary list");
            ui::kv("manifest", &m.display().to_string());
            if man.canaries.is_empty() {
                ui::note("no canaries planted");
            }
            for c in &man.canaries {
                let st = canary::state_of(c);
                let col = match st {
                    canary::CanaryState::Intact => ui::LIME,
                    _ => ui::CRITICAL,
                };
                println!("  {:<9} {}", ui::paint(st.label(), col), c.path.display());
            }
            Ok(0)
        }
    }
}

fn cmd_simulate(a: SimArgs) -> Result<i32, String> {
    let opts = SimOptions {
        files: a.files.clamp(1, 500),
        seed: a.seed,
        pace: Duration::from_millis(a.pace_ms),
        start_delay: Duration::from_millis(a.start_delay_ms),
        quiet: a.quiet,
    };
    let manifest = match &a.canary_manifest {
        Some(p) => Some(Manifest::load(p).map_err(|e| e.to_string())?),
        None => None,
    };
    if a.prepare_only {
        let m = simulate::prepare(&a.dir, &opts).map_err(|e| e.to_string())?;
        if !a.quiet {
            println!(
                "  [simulator] prepared {} sample files in {}",
                m.files.len(),
                a.dir.display()
            );
        }
        return Ok(0);
    }
    let r = simulate::run(&a.dir, &opts, manifest.as_ref()).map_err(|e| e.to_string())?;
    if !a.quiet {
        println!(
            "  [simulator] done, {} file(s) encrypted in {}",
            r.encrypted.len(),
            a.dir.display()
        );
    }
    Ok(0)
}

fn cmd_report(a: ReportArgs) -> Result<i32, String> {
    let events = read_jsonl(&a.log).map_err(|e| format!("cannot read {}: {e}", a.log.display()))?;
    if events.is_empty() {
        return Err(format!("no events in {}", a.log.display()));
    }
    let html = report::render(&events, &a.title, &a.log.display().to_string());
    std::fs::write(&a.html, html).map_err(|e| e.to_string())?;
    let s = report::summarize(&events);
    ui::banner("report");
    ui::kv("events", &events.len().to_string());
    ui::kv(
        "peak",
        &format!(
            "{} (score {})",
            s.peak_level.map(|l| l.label()).unwrap_or("CLEAR"),
            s.peak_score
        ),
    );
    ui::kv("written", &a.html.display().to_string());
    Ok(0)
}

fn count_locked(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".locked"))
                .count()
        })
        .unwrap_or(0)
}

fn fmt_secs(ms: u64) -> String {
    format!("+{:.2}s", ms as f64 / 1000.0)
}

fn cmd_demo(a: DemoArgs) -> Result<i32, String> {
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let root = std::env::temp_dir().join(format!("hisn-demo-{stamp}-{}", std::process::id()));
    let victim = root.join("victim");
    std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    let log = a.log.clone().unwrap_or_else(|| root.join("events.jsonl"));
    let manifest_path = root.join("canaries.json");

    ui::banner("demo");
    ui::note("a safe simulator will \"encrypt\" files it generates in a temporary folder");
    ui::kv("folder", &victim.display().to_string());
    ui::kv(
        "respond",
        &format!("{} (limited to the simulator process)", a.respond.as_str()),
    );
    ui::kv("log", &log.display().to_string());

    let sim_opts = SimOptions {
        files: a.files.clamp(1, 200),
        pace: Duration::from_millis(a.pace_ms),
        quiet: true,
        ..Default::default()
    };
    let marker = simulate::prepare(&victim, &sim_opts).map_err(|e| e.to_string())?;
    let mut canary_count = 0;
    if !a.no_canary {
        let r = canary::plant(std::slice::from_ref(&victim), &manifest_path)
            .map_err(|e| e.to_string())?;
        canary_count = r.planted.len();
    }
    ui::kv(
        "files",
        &format!(
            "{} generated samples, {} canaries",
            marker.files.len(),
            canary_count
        ),
    );
    println!();

    let canaries = if a.no_canary {
        HashSet::new()
    } else {
        Manifest::load(&manifest_path)
            .map_err(|e| e.to_string())?
            .keys()
    };
    let det = DetectionArgs {
        respond: a.respond,
        log: Some(log.clone()),
        window_secs: 10,
        critical: 100,
        burst: 15,
        no_attribution: false,
        no_proc_scan: false,
        baseline_limit: 1000,
        verbose: false,
    };
    let opts = MonitorOptions {
        engine: det.engine_config(a.respond, vec![log.clone(), manifest_path.clone()]),
        proc_scan: true,
        baseline_limit: 1000,
        canaries,
        ..Default::default()
    };
    let sink = sinks(Some(&log), false)?;
    let mut mon = Monitor::start(std::slice::from_ref(&victim), opts, Box::new(sink))?;
    mon.engine_mut().set_allow_only(Some(HashSet::new()));
    // Let the baseline scan finish before the attack starts.
    mon.pump(Duration::from_millis(600));

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = Command::new(exe);
    cmd.arg("--color")
        .arg("never")
        .arg("simulate")
        .arg("--dir")
        .arg(&victim)
        .arg("--files")
        .arg(sim_opts.files.to_string())
        .arg("--pace-ms")
        .arg(a.pace_ms.to_string())
        .arg("--start-delay-ms")
        .arg("300")
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if !a.no_canary {
        cmd.arg("--canary-manifest").arg(&manifest_path);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("cannot start simulator: {e}"))?;
    let child_pid = child.id();
    mon.engine_mut()
        .set_allow_only(Some([child_pid].into_iter().collect()));
    let started_ms = mon.engine().elapsed_ms();
    mon.engine_mut().info(
        Severity::Info,
        format!("simulator started (pid {child_pid})"),
    );

    let hard_stop = Instant::now() + Duration::from_secs(120);
    let mut exited_at: Option<Instant> = None;
    loop {
        mon.pump(Duration::from_millis(100));
        if exited_at.is_none() {
            if let Ok(Some(_)) = child.try_wait() {
                exited_at = Some(Instant::now());
            }
        }
        if exited_at.is_some_and(|t| t.elapsed() >= Duration::from_millis(1500)) {
            break;
        }
        if Instant::now() >= hard_stop {
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
    }
    let total_files = marker.files.len() + canary_count;
    let encrypted = count_locked(&victim);
    let stats = mon.finish();

    println!();
    println!("  {}", ui::bold("DEMO SUMMARY", ui::LIME));
    ui::kv(
        "encrypted",
        &format!("{encrypted} of {total_files} files before the attack ended"),
    );
    if let Some(t) = stats.first_signal_ms {
        ui::kv(
            "detected",
            &format!(
                "first signal {} after the simulator was launched",
                fmt_secs(t.saturating_sub(started_ms))
            ),
        );
    }
    match stats.first_critical_ms {
        Some(t) => ui::kv(
            "critical",
            &format!(
                "{} after launch, peak score {}",
                fmt_secs(t.saturating_sub(started_ms)),
                stats.peak_score
            ),
        ),
        None => ui::kv(
            "critical",
            &format!("not reached, peak score {}", stats.peak_score),
        ),
    }
    if let Some(p) = stats.responses_ok.first() {
        ui::kv(
            "response",
            &format!(
                "{} {}, the simulator process",
                a.respond.as_str(),
                p.short()
            ),
        );
    } else if a.respond != ResponseMode::Alert {
        ui::kv("response", "none (no process was attributed in time)");
    } else {
        ui::kv("response", "alert only");
    }

    if let Some(html) = &a.html {
        let events = read_jsonl(&log).map_err(|e| e.to_string())?;
        std::fs::write(html, report::render(&events, "hisn demo", "hisn demo"))
            .map_err(|e| e.to_string())?;
        ui::kv("report", &html.display().to_string());
    }
    if a.keep {
        ui::kv("kept", &root.display().to_string());
    } else {
        // Only the folder this demo created is removed.
        let _ = std::fs::remove_dir_all(&root);
        if a.log.is_some() {
            ui::kv("log", &log.display().to_string());
        }
    }
    println!();
    Ok(if stats.first_critical_ms.is_some() {
        0
    } else {
        1
    })
}
