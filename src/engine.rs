// Hisn - ransomware early warning and response
// Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
// Licensed under the MIT License. See LICENSE in the project root.

//! The detection engine: turns file system changes and process hits into
//! weighted signals, keeps a sliding-window score, raises alerts when the
//! score crosses a threshold and triggers the configured response.

use crate::attribution::{self, ProcTable};
use crate::entropy::{self, HIGH_ENTROPY};
use crate::event::{Event, EventKind, ProcessInfo, Severity, SignalKind, Sink};
use crate::heuristics::{self, CommandRule, ExtChange, MagicCheck};
use crate::paths;
use crate::respond::{self, Guard, ResponseMode};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Weight of each signal and the most it can add to one window's score.
pub fn weight_and_cap(kind: SignalKind) -> (u32, u32) {
    match kind {
        SignalKind::Canary => (100, 200),
        SignalKind::SuspiciousCommand => (80, 160),
        SignalKind::RansomNote => (50, 100),
        SignalKind::KnownRansomExtension => (35, 105),
        SignalKind::MagicMismatch => (20, 60),
        SignalKind::EntropySpike => (15, 60),
        SignalKind::SuspiciousExtension => (15, 45),
        SignalKind::Burst => (30, 30),
    }
}

/// Severity printed next to an individual signal.
pub fn signal_severity(kind: SignalKind) -> Severity {
    match kind {
        SignalKind::Canary | SignalKind::SuspiciousCommand => Severity::Critical,
        SignalKind::RansomNote | SignalKind::KnownRansomExtension => Severity::High,
        _ => Severity::Medium,
    }
}

#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Length of the sliding scoring window.
    pub window: Duration,
    pub medium: u32,
    pub high: u32,
    pub critical: u32,
    /// Distinct files changed inside one window that count as a burst.
    pub burst_threshold: usize,
    pub respond: ResponseMode,
    /// Ask the OS which process holds an affected file open.
    pub attribution: bool,
    /// Paths that never produce signals (Hisn's own log and manifest).
    pub ignore: Vec<PathBuf>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        EngineConfig {
            window: Duration::from_secs(10),
            medium: 30,
            high: 60,
            critical: 100,
            burst_threshold: 15,
            respond: ResponseMode::Alert,
            attribution: true,
            ignore: Vec::new(),
        }
    }
}

/// A normalised file system change.
#[derive(Debug, Clone)]
pub enum FsChange {
    Created(PathBuf),
    Modified(PathBuf),
    Renamed { from: PathBuf, to: PathBuf },
    Removed(PathBuf),
}

#[derive(Debug, Clone)]
struct Hit {
    at: Instant,
    kind: SignalKind,
    weight: u32,
    path_key: Option<String>,
    pids: Vec<u32>,
}

/// Counters for summaries and the demo.
#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub signals: usize,
    pub alerts: usize,
    pub peak_score: u32,
    pub peak_level: Option<Severity>,
    pub first_signal_ms: Option<u64>,
    pub first_critical_ms: Option<u64>,
    pub responses_ok: Vec<ProcessInfo>,
    pub responses_failed: Vec<ProcessInfo>,
    pub affected: HashSet<String>,
    pub attributed: HashMap<u32, ProcessInfo>,
}

pub struct Engine {
    cfg: EngineConfig,
    start: Instant,
    sink: Box<dyn Sink>,
    canaries: HashSet<String>,
    ignore: HashSet<String>,
    entropy_seen: HashMap<String, f64>,
    last_analyzed: HashMap<String, Instant>,
    attributed_paths: HashMap<String, (Instant, Vec<u32>)>,
    /// Files seen open by another process during a folder sweep.
    holders: HashMap<String, (Instant, Vec<u32>)>,
    /// Renames inside the window, old key to new key.
    renames: HashMap<String, (Instant, String)>,
    /// Folders the attribution sweeper should watch (drained by the monitor).
    pub sweep_requests: Vec<PathBuf>,
    hits: VecDeque<Hit>,
    dedup: HashMap<(String, SignalKind), Instant>,
    changes: VecDeque<(Instant, String)>,
    burst_armed: bool,
    level: Severity,
    procs: ProcTable,
    guard: Guard,
    responded: HashSet<u32>,
    warned_no_target: bool,
    pub stats: Stats,
}

impl Engine {
    pub fn new(cfg: EngineConfig, canaries: HashSet<String>, sink: Box<dyn Sink>) -> Self {
        let mut procs = ProcTable::new();
        let ancestors = procs.ancestors(std::process::id());
        let ignore = cfg.ignore.iter().map(|p| paths::key(p)).collect();
        Engine {
            cfg,
            start: Instant::now(),
            sink,
            canaries,
            ignore,
            entropy_seen: HashMap::new(),
            last_analyzed: HashMap::new(),
            attributed_paths: HashMap::new(),
            holders: HashMap::new(),
            renames: HashMap::new(),
            sweep_requests: Vec::new(),
            hits: VecDeque::new(),
            dedup: HashMap::new(),
            changes: VecDeque::new(),
            burst_armed: true,
            level: Severity::Info,
            procs,
            guard: Guard::new(&ancestors),
            responded: HashSet::new(),
            warned_no_target: false,
            stats: Stats::default(),
        }
    }

    pub fn config(&self) -> &EngineConfig {
        &self.cfg
    }

    /// Restrict responses to the given PIDs (see [`Guard::allow_only`]).
    pub fn set_allow_only(&mut self, pids: Option<HashSet<u32>>) {
        self.guard.allow_only = pids;
    }

    pub fn elapsed_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    pub fn emit(&mut self, ev: Event) {
        self.sink.emit(&ev);
    }

    pub fn info(&mut self, severity: Severity, msg: impl Into<String>) {
        let ev = Event::new(EventKind::Info, severity, self.elapsed_ms(), msg);
        self.emit(ev);
    }

    pub fn event(&self, kind: EventKind, severity: Severity, msg: impl Into<String>) -> Event {
        Event::new(kind, severity, self.elapsed_ms(), msg)
    }

    /// Record the entropy of an unchanged file seen during the baseline scan.
    pub fn record_baseline(&mut self, path: &Path, entropy: f64) {
        self.entropy_seen.entry(paths::key(path)).or_insert(entropy);
    }

    /// A process was seen holding `path` open (from the attribution sweeper).
    /// Signals already raised for that file, or for the name it was renamed
    /// to, are attributed retroactively.
    pub fn record_holders(&mut self, path: &Path, pids: Vec<u32>) {
        if pids.is_empty() || self.is_ignored(path) || !self.cfg.attribution {
            return;
        }
        let now = Instant::now();
        let k = paths::key(path);
        self.holders.insert(k.clone(), (now, pids.clone()));
        let mut keys = vec![k.clone()];
        if let Some((_, to)) = self.renames.get(&k) {
            keys.push(to.clone());
        }
        let mut newly = false;
        for h in self.hits.iter_mut() {
            if h.pids.is_empty() && h.path_key.as_ref().is_some_and(|pk| keys.contains(pk)) {
                h.pids = pids.clone();
                newly = true;
            }
        }
        if !newly {
            return;
        }
        for pid in &pids {
            if self.stats.attributed.contains_key(pid) {
                continue;
            }
            let info = self.describe(*pid);
            let mut ev = self.event(
                EventKind::Info,
                Severity::High,
                format!("attributed to {}: it had the file open", info.short()),
            );
            ev.path = Some(path.display().to_string());
            ev.process = Some(info);
            self.emit(ev);
        }
        if self.level == Severity::Critical {
            self.respond();
        }
    }

    /// Current score of the sliding window.
    pub fn score(&self) -> u32 {
        let mut per_kind: HashMap<SignalKind, u32> = HashMap::new();
        for h in &self.hits {
            *per_kind.entry(h.kind).or_default() += h.weight;
        }
        per_kind
            .into_iter()
            .map(|(k, sum)| sum.min(weight_and_cap(k).1))
            .sum()
    }

    pub fn level_for(&self, score: u32) -> Severity {
        if score >= self.cfg.critical {
            Severity::Critical
        } else if score >= self.cfg.high {
            Severity::High
        } else if score >= self.cfg.medium {
            Severity::Medium
        } else {
            Severity::Info
        }
    }

    pub fn level(&self) -> Severity {
        self.level
    }

    fn prune(&mut self, now: Instant) {
        let w = self.cfg.window;
        while self.hits.front().is_some_and(|h| now - h.at > w) {
            self.hits.pop_front();
        }
        while self.changes.front().is_some_and(|c| now - c.0 > w) {
            self.changes.pop_front();
        }
        self.dedup.retain(|_, t| now - *t <= w);
        self.attributed_paths.retain(|_, (t, _)| now - *t <= w);
        self.holders.retain(|_, (t, _)| now - *t <= w);
        self.renames.retain(|_, (t, _)| now - *t <= w);
        self.last_analyzed
            .retain(|_, t| now - *t <= Duration::from_secs(2));
    }

    /// Periodic housekeeping: expire the window and relax the alert level.
    pub fn tick(&mut self) {
        let now = Instant::now();
        self.prune(now);
        let distinct = self.distinct_changes();
        if distinct < self.cfg.burst_threshold / 2 {
            self.burst_armed = true;
        }
        if self.level > Severity::Info && self.score() < self.cfg.medium {
            self.level = Severity::Info;
            self.warned_no_target = false;
            self.info(
                Severity::Info,
                "activity window cleared, score back to normal",
            );
        }
    }

    fn distinct_changes(&self) -> usize {
        self.changes
            .iter()
            .map(|(_, k)| k.as_str())
            .collect::<HashSet<_>>()
            .len()
    }

    fn is_ignored(&self, path: &Path) -> bool {
        if path
            .file_name()
            .is_some_and(|n| n == crate::simulate::MARKER)
        {
            return true;
        }
        self.ignore.contains(&paths::key(path))
    }

    /// Process one file system change.
    pub fn handle_fs(&mut self, change: FsChange) {
        let now = Instant::now();
        self.prune(now);
        match change {
            FsChange::Created(p) => {
                if self.is_ignored(&p) {
                    return;
                }
                if self.canaries.contains(&paths::key(&p)) {
                    self.canary_hit(&p, "canary path re-created");
                }
                if heuristics::is_ransom_note(&p) && p.is_file() {
                    let pids = self.attribute(&p);
                    self.signal(
                        SignalKind::RansomNote,
                        Some(&p),
                        pids,
                        "ransom note file name".into(),
                    );
                }
                self.analyze_content(&p, None, false);
            }
            FsChange::Modified(p) => {
                if self.is_ignored(&p) || p.is_dir() {
                    return;
                }
                self.record_change(&p, now);
                if self.canaries.contains(&paths::key(&p)) {
                    self.canary_hit(&p, "canary content modified");
                }
                self.analyze_content(&p, None, true);
            }
            FsChange::Renamed { from, to } => {
                if self.is_ignored(&to) {
                    return;
                }
                self.record_change(&to, now);
                if self.canaries.contains(&paths::key(&from)) {
                    self.canary_hit(&from, "canary renamed");
                }
                // Carry the previous entropy and already-raised signals over to
                // the new name, so one file is not counted twice.
                let (fk, tk) = (paths::key(&from), paths::key(&to));
                self.renames.insert(fk.clone(), (now, tk.clone()));
                if let Some(e) = self.entropy_seen.remove(&fk) {
                    self.entropy_seen.insert(tk.clone(), e);
                }
                let moved: Vec<_> = self
                    .dedup
                    .iter()
                    .filter(|((k, _), _)| *k == fk)
                    .map(|((_, kind), t)| (*kind, *t))
                    .collect();
                for (kind, t) in moved {
                    self.dedup.insert((tk.clone(), kind), t);
                }
                let rename_pids = self.attribute_rename(&from, &to);
                if heuristics::is_ransom_note(&to) {
                    self.signal(
                        SignalKind::RansomNote,
                        Some(&to),
                        rename_pids.clone(),
                        "file renamed to a ransom note name".into(),
                    );
                }
                let inner = match heuristics::classify_ext_change(&from, &to) {
                    ExtChange::KnownRansom(ext) => {
                        self.signal(
                            SignalKind::KnownRansomExtension,
                            Some(&to),
                            rename_pids.clone(),
                            format!("renamed to .{ext}"),
                        );
                        heuristics::ext_of(&from)
                    }
                    ExtChange::Suspicious(ext) => {
                        self.signal(
                            SignalKind::SuspiciousExtension,
                            Some(&to),
                            rename_pids.clone(),
                            format!("renamed to random-looking .{ext}"),
                        );
                        heuristics::ext_of(&from)
                    }
                    _ => None,
                };
                self.analyze_content(&to, inner, true);
            }
            FsChange::Removed(p) => {
                if self.is_ignored(&p) {
                    return;
                }
                self.record_change(&p, now);
                if self.canaries.contains(&paths::key(&p)) {
                    self.canary_hit(&p, "canary deleted");
                }
                self.entropy_seen.remove(&paths::key(&p));
            }
        }
    }

    /// A process was seen running a backup-destroying command.
    pub fn handle_command(&mut self, info: ProcessInfo, rule: &CommandRule) {
        self.stats.attributed.insert(info.pid, info.clone());
        let pid = info.pid;
        self.signal(
            SignalKind::SuspiciousCommand,
            None,
            vec![pid],
            format!("{}: {}", rule.description, info.short()),
        );
    }

    fn record_change(&mut self, p: &Path, now: Instant) {
        self.changes.push_back((now, paths::key(p)));
        let distinct = self.distinct_changes();
        if distinct >= self.cfg.burst_threshold && self.burst_armed {
            self.burst_armed = false;
            let secs = self.cfg.window.as_secs();
            self.signal(
                SignalKind::Burst,
                None,
                Vec::new(),
                format!("{distinct} files changed within {secs}s"),
            );
        }
    }

    /// Holders recorded for the old name of a renamed file, carried over
    /// to the new name. No new query: the old path no longer exists.
    fn attribute_rename(&mut self, from: &Path, to: &Path) -> Vec<u32> {
        if !self.cfg.attribution {
            return Vec::new();
        }
        let k = paths::key(from);
        let found = self
            .holders
            .get(&k)
            .or_else(|| self.attributed_paths.get(&k))
            .cloned();
        match found {
            Some((t, pids)) => {
                self.holders.insert(paths::key(to), (t, pids.clone()));
                pids
            }
            None => Vec::new(),
        }
    }

    fn canary_hit(&mut self, p: &Path, what: &str) {
        let pids = self.attribute(p);
        self.signal(SignalKind::Canary, Some(p), pids, what.into());
    }

    /// Which processes hold (or were recently seen holding) `p` open.
    /// Every call also asks for the file's folder to be swept, so the next
    /// file an encryptor opens is recorded while it is still open.
    fn attribute(&mut self, p: &Path) -> Vec<u32> {
        if !self.cfg.attribution {
            return Vec::new();
        }
        let k = paths::key(p);
        let mut pids = self
            .holders
            .get(&k)
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        if pids.is_empty() {
            if let Some((_, cached)) = self.attributed_paths.get(&k) {
                pids = cached.clone();
            }
        }
        if pids.is_empty() && p.exists() {
            pids = attribution::who_has_open(p);
            self.attributed_paths
                .insert(k, (Instant::now(), pids.clone()));
        }
        if let Some(dir) = p.parent() {
            if !self.sweep_requests.iter().any(|d| d == dir) {
                self.sweep_requests.push(dir.to_path_buf());
            }
        }
        pids
    }

    /// Entropy and magic-byte checks on a file's current content.
    /// `type_ext` overrides the extension used for the type (for
    /// `report.docx.locked` it is `docx`).
    fn analyze_content(&mut self, p: &Path, type_ext: Option<String>, judge: bool) {
        let k = paths::key(p);
        let now = Instant::now();
        if let Some(t) = self.last_analyzed.get(&k) {
            if now - *t < Duration::from_millis(250) {
                return;
            }
        }
        let Ok(sample) = entropy::sample_file(p) else {
            return;
        };
        if judge {
            self.last_analyzed.insert(k.clone(), now);
        }
        let ext = type_ext
            .or_else(|| heuristics::ext_of(p))
            .unwrap_or_default();
        let prev = self.entropy_seen.get(&k).copied();
        if sample.is_meaningful() {
            // The baseline only follows benign changes. A sharp rise keeps the
            // older, lower baseline so a file that is encrypted in several
            // passes is still compared with its original content.
            let sharp_rise =
                prev.is_some_and(|b| sample.entropy > b + 0.5 && sample.entropy >= 6.0);
            if !sharp_rise {
                self.entropy_seen.insert(k, sample.entropy);
            }
        }
        if !judge {
            return;
        }

        let mut found: Vec<(SignalKind, String)> = Vec::new();
        if sample.is_meaningful() && sample.entropy >= HIGH_ENTROPY {
            match prev {
                Some(before) if before <= 6.8 && sample.entropy - before >= 1.0 => {
                    found.push((
                        SignalKind::EntropySpike,
                        format!("entropy {:.2} -> {:.2} bits/byte", before, sample.entropy),
                    ));
                }
                None if heuristics::is_low_entropy_type(&ext) => {
                    found.push((
                        SignalKind::EntropySpike,
                        format!("entropy {:.2} bits/byte on a .{ext} file", sample.entropy),
                    ));
                }
                _ => {}
            }
        }
        if heuristics::check_magic(&ext, &sample.header) == MagicCheck::Mismatch {
            found.push((
                SignalKind::MagicMismatch,
                format!("header is not a valid .{ext}"),
            ));
        }
        if found.is_empty() {
            return;
        }
        let pids = self.attribute(p);
        for (kind, msg) in found {
            self.signal(kind, Some(p), pids.clone(), msg);
        }
    }

    /// Record a signal, emit it, and re-evaluate the alert level.
    fn signal(&mut self, kind: SignalKind, path: Option<&Path>, pids: Vec<u32>, msg: String) {
        let now = Instant::now();
        let dedup_key = match (path, kind) {
            (_, SignalKind::SuspiciousCommand) => {
                (format!("pid:{}", pids.first().unwrap_or(&0)), kind)
            }
            (Some(p), _) => (paths::key(p), kind),
            (None, _) => (String::new(), kind),
        };
        if self.dedup.contains_key(&dedup_key) {
            return;
        }
        self.dedup.insert(dedup_key, now);

        let (weight, _) = weight_and_cap(kind);
        self.hits.push_back(Hit {
            at: now,
            kind,
            weight,
            path_key: path.map(paths::key),
            pids: pids.clone(),
        });
        let score = self.score();
        let t_ms = self.elapsed_ms();
        self.stats.signals += 1;
        self.stats.first_signal_ms.get_or_insert(t_ms);
        self.stats.peak_score = self.stats.peak_score.max(score);
        if let Some(p) = path {
            self.stats.affected.insert(p.display().to_string());
        }

        let mut ev = self.event(EventKind::Signal, signal_severity(kind), msg);
        ev.signal = Some(kind);
        ev.path = path.map(|p| p.display().to_string());
        ev.weight = Some(weight);
        ev.score = Some(score);
        if let Some(&pid) = pids.first() {
            let info = self.describe(pid);
            ev.process = Some(info);
        }
        self.emit(ev);
        self.evaluate(score);
    }

    fn describe(&mut self, pid: u32) -> ProcessInfo {
        if let Some(i) = self.stats.attributed.get(&pid) {
            return i.clone();
        }
        let info = self.procs.describe(pid);
        self.stats.attributed.insert(pid, info.clone());
        info
    }

    fn window_pids(&self) -> Vec<u32> {
        let mut out = Vec::new();
        for h in &self.hits {
            for p in &h.pids {
                if !out.contains(p) {
                    out.push(*p);
                }
            }
        }
        out
    }

    fn evaluate(&mut self, score: u32) {
        let new_level = self.level_for(score);
        if new_level > self.level {
            self.level = new_level;
            self.stats.alerts += 1;
            if self.stats.peak_level.is_none_or(|l| new_level > l) {
                self.stats.peak_level = Some(new_level);
            }
            if new_level == Severity::Critical && self.stats.first_critical_ms.is_none() {
                self.stats.first_critical_ms = Some(self.elapsed_ms());
            }
            let msg = self.alert_message(score);
            let mut ev = self.event(EventKind::Alert, new_level, msg);
            ev.score = Some(score);
            if let Some(&pid) = self.window_pids().first() {
                ev.process = Some(self.describe(pid));
            }
            self.emit(ev);
        }
        if self.level == Severity::Critical {
            self.respond();
        }
    }

    fn alert_message(&mut self, score: u32) -> String {
        let mut kinds: Vec<&str> = Vec::new();
        for k in SignalKind::ALL {
            if self.hits.iter().any(|h| h.kind == k) {
                kinds.push(k.id());
            }
        }
        let pids = self.window_pids();
        let who = if pids.is_empty() {
            "no process attributed yet".to_string()
        } else {
            let names: Vec<String> = pids.iter().map(|p| self.describe(*p).short()).collect();
            format!("attributed to {}", names.join(", "))
        };
        format!(
            "score {score} in {}s window, signals: {}, {who}",
            self.cfg.window.as_secs(),
            kinds.join(" + ")
        )
    }

    fn respond(&mut self) {
        let pids = self.window_pids();
        if pids.is_empty() {
            if !self.warned_no_target {
                self.warned_no_target = true;
                let msg = match self.cfg.respond {
                    ResponseMode::Alert => {
                        "response mode is alert, no process attributed".to_string()
                    }
                    m => format!(
                        "no process attributed yet, cannot {} (keep watching)",
                        m.as_str()
                    ),
                };
                self.info(Severity::High, msg);
            }
            return;
        }
        for pid in pids {
            if !self.responded.insert(pid) {
                continue;
            }
            let info = self.describe(pid);
            if self.cfg.respond == ResponseMode::Alert {
                self.info(
                    Severity::High,
                    format!(
                        "response mode is alert, not stopping {} (use --respond suspend|kill)",
                        info.short()
                    ),
                );
                continue;
            }
            if let Err(reason) = self.guard.check(pid, &info.name) {
                self.info(
                    Severity::High,
                    format!("not acting on {}: {reason}", info.short()),
                );
                continue;
            }
            let mode = self.cfg.respond;
            let result = respond::act(mode, pid);
            let ok = result.is_ok();
            let detail = match result {
                Ok(s) | Err(s) => s,
            };
            let verb = match mode {
                ResponseMode::Suspend => "suspended",
                ResponseMode::Kill => "killed",
                ResponseMode::Alert => "alerted",
            };
            let msg = if ok {
                format!("{verb} {}: {detail}", info.short())
            } else {
                format!("could not {} {}: {detail}", mode.as_str(), info.short())
            };
            let mut ev = self.event(EventKind::Response, Severity::Critical, msg);
            ev.process = Some(info.clone());
            ev.action = Some(mode.as_str().into());
            ev.ok = Some(ok);
            self.emit(ev);
            if ok {
                self.stats.responses_ok.push(info);
            } else {
                self.stats.responses_failed.push(info);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::MemorySink;
    use crate::simulate::{keystream_xor, SplitMix64};

    fn engine(cfg: EngineConfig, canaries: HashSet<String>) -> (Engine, MemorySink) {
        let sink = MemorySink::default();
        (Engine::new(cfg, canaries, Box::new(sink.clone())), sink)
    }

    fn quiet_cfg() -> EngineConfig {
        EngineConfig {
            attribution: false,
            ..Default::default()
        }
    }

    fn text(n: usize) -> Vec<u8> {
        "Minutes of the weekly project meeting, action items and owners. "
            .repeat(n)
            .into_bytes()
    }

    #[test]
    fn score_respects_caps() {
        let (mut e, _) = engine(quiet_cfg(), HashSet::new());
        for i in 0..10 {
            e.signal(
                SignalKind::EntropySpike,
                Some(Path::new(&format!("f{i}.txt"))),
                vec![],
                "x".into(),
            );
        }
        assert_eq!(e.score(), weight_and_cap(SignalKind::EntropySpike).1);
        assert_eq!(e.level(), Severity::High);
    }

    #[test]
    fn duplicate_signals_count_once() {
        let (mut e, _) = engine(quiet_cfg(), HashSet::new());
        for _ in 0..5 {
            e.signal(
                SignalKind::MagicMismatch,
                Some(Path::new("same.docx")),
                vec![],
                "x".into(),
            );
        }
        assert_eq!(e.score(), 20);
    }

    #[test]
    fn thresholds_map_to_levels() {
        let (e, _) = engine(quiet_cfg(), HashSet::new());
        assert_eq!(e.level_for(0), Severity::Info);
        assert_eq!(e.level_for(30), Severity::Medium);
        assert_eq!(e.level_for(60), Severity::High);
        assert_eq!(e.level_for(100), Severity::Critical);
    }

    #[test]
    fn encrypting_a_text_file_is_flagged() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("notes.txt");
        std::fs::write(&p, text(400)).unwrap();
        let (mut e, sink) = engine(quiet_cfg(), HashSet::new());
        e.handle_fs(FsChange::Created(p.clone()));
        let mut data = std::fs::read(&p).unwrap();
        keystream_xor(&mut data, 99);
        std::fs::write(&p, &data).unwrap();
        e.handle_fs(FsChange::Modified(p.clone()));
        let locked = dir.path().join("notes.txt.locked");
        std::fs::rename(&p, &locked).unwrap();
        e.handle_fs(FsChange::Renamed {
            from: p.clone(),
            to: locked.clone(),
        });
        let evs = sink.0.lock().unwrap();
        let kinds: Vec<_> = evs.iter().filter_map(|ev| ev.signal).collect();
        assert!(kinds.contains(&SignalKind::EntropySpike), "{kinds:?}");
        assert!(kinds.contains(&SignalKind::KnownRansomExtension));
        assert_eq!(e.score(), 15 + 35);
    }

    #[test]
    fn compressed_file_rewrite_is_not_flagged() {
        // A .zip rewritten with different random-looking content: high
        // entropy before and after, valid header, no signal.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("archive.zip");
        let mut rng = SplitMix64::new(1);
        let mut body = vec![0u8; 40_000];
        rng.fill(&mut body);
        let mut v = b"PK\x03\x04".to_vec();
        v.extend_from_slice(&body);
        std::fs::write(&p, &v).unwrap();
        let (mut e, _) = engine(quiet_cfg(), HashSet::new());
        e.handle_fs(FsChange::Created(p.clone()));
        rng.fill(&mut body);
        let mut v2 = b"PK\x03\x04".to_vec();
        v2.extend_from_slice(&body);
        std::thread::sleep(Duration::from_millis(300));
        std::fs::write(&p, &v2).unwrap();
        e.handle_fs(FsChange::Modified(p));
        assert_eq!(e.score(), 0);
    }

    #[test]
    fn unknown_previous_compressed_type_is_not_flagged() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("movie.mp4");
        let mut body = vec![0u8; 40_000];
        SplitMix64::new(3).fill(&mut body);
        std::fs::write(&p, &body).unwrap();
        let (mut e, _) = engine(quiet_cfg(), HashSet::new());
        e.handle_fs(FsChange::Modified(p));
        assert_eq!(e.score(), 0);
    }

    #[test]
    fn magic_mismatch_on_docx() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("report.docx");
        let mut body = vec![0u8; 8_000];
        SplitMix64::new(5).fill(&mut body);
        body[0] = 0x13;
        std::fs::write(&p, &body).unwrap();
        let (mut e, sink) = engine(quiet_cfg(), HashSet::new());
        e.handle_fs(FsChange::Modified(p));
        let evs = sink.0.lock().unwrap();
        assert!(evs
            .iter()
            .any(|ev| ev.signal == Some(SignalKind::MagicMismatch)));
    }

    #[test]
    fn canary_touch_is_critical() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("000_passwords.docx");
        std::fs::write(&p, b"PK\x03\x04 decoy").unwrap();
        let canaries: HashSet<String> = [paths::key(&p)].into_iter().collect();
        let (mut e, sink) = engine(quiet_cfg(), canaries);
        e.handle_fs(FsChange::Modified(p));
        assert_eq!(e.level(), Severity::Critical);
        let evs = sink.0.lock().unwrap();
        assert!(evs
            .iter()
            .any(|ev| ev.kind == EventKind::Alert && ev.severity == Severity::Critical));
    }

    #[test]
    fn ransom_note_and_burst() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = EngineConfig {
            burst_threshold: 5,
            ..quiet_cfg()
        };
        let (mut e, sink) = engine(cfg, HashSet::new());
        for i in 0..6 {
            let p = dir.path().join(format!("f{i}.txt"));
            std::fs::write(&p, b"short").unwrap();
            e.handle_fs(FsChange::Modified(p));
        }
        let note = dir.path().join("HOW_TO_RECOVER_FILES.txt");
        std::fs::write(&note, b"pay").unwrap();
        e.handle_fs(FsChange::Created(note));
        let evs = sink.0.lock().unwrap();
        let kinds: Vec<_> = evs.iter().filter_map(|ev| ev.signal).collect();
        assert_eq!(kinds.iter().filter(|k| **k == SignalKind::Burst).count(), 1);
        assert!(kinds.contains(&SignalKind::RansomNote));
        assert_eq!(e.score(), 30 + 50);
    }

    #[test]
    fn ignored_paths_are_silent() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("HOW_TO_DECRYPT.txt");
        std::fs::write(&log, b"x").unwrap();
        let cfg = EngineConfig {
            ignore: vec![log.clone()],
            ..quiet_cfg()
        };
        let (mut e, _) = engine(cfg, HashSet::new());
        e.handle_fs(FsChange::Created(log));
        assert_eq!(e.score(), 0);
    }

    #[test]
    fn command_hit_scores_high() {
        let (mut e, _) = engine(quiet_cfg(), HashSet::new());
        let rule = heuristics::match_command("vssadmin delete shadows /all").unwrap();
        e.handle_command(
            ProcessInfo {
                pid: 999_999,
                name: "vssadmin.exe".into(),
                exe: None,
                cmdline: Some("vssadmin delete shadows /all".into()),
            },
            rule,
        );
        assert_eq!(e.score(), 80);
        assert_eq!(e.level(), Severity::High);
    }
}
