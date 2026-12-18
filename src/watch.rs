// Hisn - ransomware early warning and response
// Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
// Licensed under the MIT License. See LICENSE in the project root.

//! Wires file system notifications, the process poller and the baseline
//! scanner into the detection engine.

use crate::attribution::{self, ProcTable};
use crate::engine::{Engine, EngineConfig, FsChange, Stats};
use crate::entropy;
use crate::event::{EventKind, ProcessInfo, Severity, Sink};
use crate::heuristics::CommandRule;
use notify::event::{ModifyKind, RenameMode};
use notify::{EventKind as NKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

enum Input {
    Fs(notify::Result<notify::Event>),
    Command(ProcessInfo, &'static CommandRule),
    Baseline(PathBuf, f64),
    BaselineDone(usize),
    Holders(PathBuf, Vec<u32>),
}

#[derive(Debug, Clone)]
pub struct MonitorOptions {
    pub engine: EngineConfig,
    /// Poll running processes for backup-destroying commands.
    pub proc_scan: bool,
    pub proc_interval: Duration,
    /// Files sampled up front so later rewrites can be compared with their
    /// original entropy. 0 disables the baseline scan.
    pub baseline_limit: usize,
    /// Comparison keys of canary files (see [`crate::paths::key`]).
    pub canaries: HashSet<String>,
}

impl Default for MonitorOptions {
    fn default() -> Self {
        MonitorOptions {
            engine: EngineConfig::default(),
            proc_scan: true,
            proc_interval: Duration::from_secs(2),
            baseline_limit: 2000,
            canaries: HashSet::new(),
        }
    }
}

/// A running watch session.
pub struct Monitor {
    engine: Engine,
    rx: Receiver<Input>,
    _watcher: RecommendedWatcher,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    pending_from: Option<PathBuf>,
    last_tick: Instant,
    sweep_tx: Option<Sender<PathBuf>>,
    last_rename: Option<(PathBuf, PathBuf)>,
}

impl Monitor {
    pub fn start(
        dirs: &[PathBuf],
        opts: MonitorOptions,
        sink: Box<dyn Sink>,
    ) -> Result<Monitor, String> {
        if dirs.is_empty() {
            return Err("no folders to watch".into());
        }
        let (tx, rx) = channel::<Input>();
        let fs_tx = tx.clone();
        let mut watcher = notify::recommended_watcher(move |res| {
            let _ = fs_tx.send(Input::Fs(res));
        })
        .map_err(|e| format!("cannot start file watcher: {e}"))?;
        for d in dirs {
            watcher
                .watch(d, RecursiveMode::Recursive)
                .map_err(|e| format!("cannot watch {}: {e}", d.display()))?;
        }

        let mut engine = Engine::new(opts.engine.clone(), opts.canaries.clone(), sink);
        let mut ev = engine.event(
            EventKind::SessionStart,
            Severity::Info,
            format!(
                "watching {} folder(s), {} canaries, respond={}",
                dirs.len(),
                opts.canaries.len(),
                opts.engine.respond.as_str()
            ),
        );
        ev.path = Some(
            dirs.iter()
                .map(|d| d.display().to_string())
                .collect::<Vec<_>>()
                .join(";"),
        );
        engine.emit(ev);

        let stop = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();
        if opts.baseline_limit > 0 {
            threads.push(spawn_baseline(
                dirs.to_vec(),
                opts.baseline_limit,
                tx.clone(),
                stop.clone(),
            ));
        }
        if opts.proc_scan {
            threads.push(spawn_proc_scan(
                opts.proc_interval,
                tx.clone(),
                stop.clone(),
            ));
        }
        let mut sweep_tx = None;
        if opts.engine.attribution && cfg!(windows) {
            let (stx, srx) = channel::<PathBuf>();
            threads.push(spawn_sweeper(srx, tx.clone(), stop.clone()));
            sweep_tx = Some(stx);
        }
        drop(tx);

        Ok(Monitor {
            engine,
            rx,
            _watcher: watcher,
            stop,
            threads,
            pending_from: None,
            last_tick: Instant::now(),
            sweep_tx,
            last_rename: None,
        })
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    pub fn engine_mut(&mut self) -> &mut Engine {
        &mut self.engine
    }

    /// Process incoming events for up to `max`.
    pub fn pump(&mut self, max: Duration) {
        let deadline = Instant::now() + max;
        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let wait = (deadline - now).min(Duration::from_millis(100));
            match self.rx.recv_timeout(wait) {
                Ok(input) => {
                    self.handle(input);
                    self.forward_sweeps();
                }
                Err(RecvTimeoutError::Timeout) => self.flush_pending(),
                Err(RecvTimeoutError::Disconnected) => {
                    std::thread::sleep(wait);
                }
            }
            if self.last_tick.elapsed() >= Duration::from_millis(500) {
                self.last_tick = Instant::now();
                self.engine.tick();
            }
        }
    }

    fn forward_sweeps(&mut self) {
        let dirs = std::mem::take(&mut self.engine.sweep_requests);
        if let Some(tx) = &self.sweep_tx {
            for d in dirs {
                let _ = tx.send(d);
            }
        }
    }

    fn flush_pending(&mut self) {
        if let Some(from) = self.pending_from.take() {
            self.engine.handle_fs(FsChange::Removed(from));
        }
    }

    fn handle(&mut self, input: Input) {
        match input {
            Input::Fs(Ok(ev)) => self.handle_notify(ev),
            Input::Fs(Err(e)) => self
                .engine
                .info(Severity::Medium, format!("watcher error: {e}")),
            Input::Command(info, rule) => self.engine.handle_command(info, rule),
            Input::Baseline(p, e) => self.engine.record_baseline(&p, e),
            Input::Holders(p, pids) => self.engine.record_holders(&p, pids),
            Input::BaselineDone(n) => self
                .engine
                .info(Severity::Info, format!("baseline ready, {n} files sampled")),
        }
    }

    fn handle_notify(&mut self, ev: notify::Event) {
        let mut paths = ev.paths.into_iter();
        match ev.kind {
            NKind::Modify(ModifyKind::Name(RenameMode::From)) => {
                self.flush_pending();
                self.pending_from = paths.next();
            }
            NKind::Modify(ModifyKind::Name(RenameMode::To)) => {
                if let Some(to) = paths.next() {
                    match self.pending_from.take() {
                        Some(from) => {
                            self.last_rename = Some((from.clone(), to.clone()));
                            self.engine.handle_fs(FsChange::Renamed { from, to });
                        }
                        None => self.engine.handle_fs(FsChange::Created(to)),
                    }
                }
            }
            NKind::Modify(ModifyKind::Name(RenameMode::Both)) => {
                self.flush_pending();
                if let (Some(from), Some(to)) = (paths.next(), paths.next()) {
                    // inotify reports From, To and then Both for one rename.
                    let pair = (from, to);
                    if self.last_rename.as_ref() != Some(&pair) {
                        let (from, to) = pair.clone();
                        self.last_rename = Some(pair);
                        self.engine.handle_fs(FsChange::Renamed { from, to });
                    }
                }
            }
            NKind::Modify(ModifyKind::Name(_)) => {
                self.flush_pending();
                for p in paths {
                    if p.exists() {
                        self.engine.handle_fs(FsChange::Created(p));
                    } else {
                        self.engine.handle_fs(FsChange::Removed(p));
                    }
                }
            }
            NKind::Create(_) => {
                self.flush_pending();
                for p in paths {
                    self.engine.handle_fs(FsChange::Created(p));
                }
            }
            NKind::Modify(_) | NKind::Any => {
                self.flush_pending();
                for p in paths {
                    self.engine.handle_fs(FsChange::Modified(p));
                }
            }
            NKind::Remove(_) => {
                self.flush_pending();
                for p in paths {
                    self.engine.handle_fs(FsChange::Removed(p));
                }
            }
            NKind::Access(_) | NKind::Other => {}
        }
    }

    /// Stop background threads and return the session statistics.
    pub fn finish(mut self) -> Stats {
        self.flush_pending();
        self.stop.store(true, Ordering::Relaxed);
        self.sweep_tx = None;
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        let s = &self.engine.stats;
        let msg = format!(
            "session ended: {} signal(s), {} alert(s), peak score {}, {} response(s)",
            s.signals,
            s.alerts,
            s.peak_score,
            s.responses_ok.len() + s.responses_failed.len()
        );
        let mut ev = self
            .engine
            .event(EventKind::SessionEnd, Severity::Info, msg);
        ev.score = Some(self.engine.stats.peak_score);
        self.engine.emit(ev);
        self.engine.stats.clone()
    }
}

fn spawn_baseline(
    dirs: Vec<PathBuf>,
    limit: usize,
    tx: Sender<Input>,
    stop: Arc<AtomicBool>,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut stack: Vec<PathBuf> = dirs;
        let mut count = 0usize;
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                if stop.load(Ordering::Relaxed) || count >= limit {
                    let _ = tx.send(Input::BaselineDone(count));
                    return;
                }
                let Ok(ft) = entry.file_type() else { continue };
                let p = entry.path();
                if ft.is_dir() {
                    stack.push(p);
                } else if ft.is_file() {
                    if let Some(e) = baseline_entropy(&p) {
                        count += 1;
                        if tx.send(Input::Baseline(p, e)).is_err() {
                            return;
                        }
                    }
                }
            }
        }
        let _ = tx.send(Input::BaselineDone(count));
    })
}

fn baseline_entropy(p: &Path) -> Option<f64> {
    let s = entropy::sample_file(p).ok()?;
    s.is_meaningful().then_some(s.entropy)
}

fn spawn_proc_scan(interval: Duration, tx: Sender<Input>, stop: Arc<AtomicBool>) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut table = ProcTable::new();
        let mut seen = HashSet::new();
        while !stop.load(Ordering::Relaxed) {
            for (info, rule) in table.scan_suspicious(&mut seen) {
                if tx.send(Input::Command(info, rule)).is_err() {
                    return;
                }
            }
            let until = Instant::now() + interval;
            while Instant::now() < until {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    })
}

/// Keeps sweeping "hot" folders (those with recent signals) for files that
/// another process holds open, for one scoring window after each request.
fn spawn_sweeper(
    rx: Receiver<PathBuf>,
    tx: Sender<Input>,
    stop: Arc<AtomicBool>,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let hot_for = Duration::from_secs(10);
        let mut hot: Vec<(PathBuf, Instant)> = Vec::new();
        let mut reported: HashSet<(PathBuf, u32)> = HashSet::new();
        while !stop.load(Ordering::Relaxed) {
            let wait = if hot.is_empty() {
                Duration::from_millis(200)
            } else {
                Duration::from_millis(20)
            };
            match rx.recv_timeout(wait) {
                Ok(d) => add_hot(&mut hot, d),
                Err(RecvTimeoutError::Disconnected) => return,
                Err(RecvTimeoutError::Timeout) => {}
            }
            while let Ok(d) = rx.try_recv() {
                add_hot(&mut hot, d);
            }
            hot.retain(|(_, t)| t.elapsed() < hot_for);
            for (dir, _) in &hot {
                let Ok(rd) = std::fs::read_dir(dir) else {
                    continue;
                };
                let files: Vec<PathBuf> = rd
                    .flatten()
                    .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                    .map(|e| e.path())
                    .take(512)
                    .collect();
                for (path, pids) in attribution::find_holders(&files) {
                    let fresh: Vec<u32> = pids
                        .into_iter()
                        .filter(|p| reported.insert((path.clone(), *p)))
                        .collect();
                    if !fresh.is_empty() && tx.send(Input::Holders(path, fresh)).is_err() {
                        return;
                    }
                }
            }
        }
    })
}

fn add_hot(hot: &mut Vec<(PathBuf, Instant)>, dir: PathBuf) {
    match hot.iter_mut().find(|(d, _)| *d == dir) {
        Some(entry) => entry.1 = Instant::now(),
        None => hot.push((dir, Instant::now())),
    }
}
