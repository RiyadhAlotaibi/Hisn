// Hisn - ransomware early warning and response
// Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
// Licensed under the MIT License. See LICENSE in the project root.

//! Event records shared by the engine, the terminal output, the JSONL log and
//! the HTML report, plus the sinks that receive them.

use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
}

/// The behaviour that produced a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalKind {
    Canary,
    SuspiciousCommand,
    RansomNote,
    KnownRansomExtension,
    MagicMismatch,
    EntropySpike,
    SuspiciousExtension,
    Burst,
}

impl SignalKind {
    pub const ALL: [SignalKind; 8] = [
        SignalKind::Canary,
        SignalKind::SuspiciousCommand,
        SignalKind::RansomNote,
        SignalKind::KnownRansomExtension,
        SignalKind::MagicMismatch,
        SignalKind::EntropySpike,
        SignalKind::SuspiciousExtension,
        SignalKind::Burst,
    ];

    pub fn id(self) -> &'static str {
        match self {
            SignalKind::Canary => "canary",
            SignalKind::SuspiciousCommand => "suspicious_command",
            SignalKind::RansomNote => "ransom_note",
            SignalKind::KnownRansomExtension => "known_ransom_extension",
            SignalKind::MagicMismatch => "magic_mismatch",
            SignalKind::EntropySpike => "entropy_spike",
            SignalKind::SuspiciousExtension => "suspicious_extension",
            SignalKind::Burst => "burst",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            SignalKind::Canary => "Canary file touched",
            SignalKind::SuspiciousCommand => "Backup-destroying command",
            SignalKind::RansomNote => "Ransom note created",
            SignalKind::KnownRansomExtension => "Known ransomware extension",
            SignalKind::MagicMismatch => "Header no longer matches type",
            SignalKind::EntropySpike => "Content became random-looking",
            SignalKind::SuspiciousExtension => "Random-looking extension",
            SignalKind::Burst => "Burst of file changes",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    SessionStart,
    Info,
    Signal,
    Alert,
    Response,
    SessionEnd,
}

/// A process that Hisn believes is responsible for a change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
}

impl ProcessInfo {
    pub fn short(&self) -> String {
        format!("{} (pid {})", self.name, self.pid)
    }
}

/// One line of the JSONL log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    /// Wall clock time, RFC 3339 with milliseconds.
    pub ts: String,
    /// Milliseconds since the session started.
    pub t_ms: u64,
    pub kind: EventKind,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<SignalKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
}

impl Event {
    pub fn new(kind: EventKind, severity: Severity, t_ms: u64, message: impl Into<String>) -> Self {
        Event {
            ts: chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, false),
            t_ms,
            kind,
            severity,
            signal: None,
            path: None,
            message: message.into(),
            weight: None,
            score: None,
            process: None,
            action: None,
            ok: None,
        }
    }
}

/// Anything that wants to receive events.
pub trait Sink: Send {
    fn emit(&mut self, ev: &Event);
}

/// Appends events as JSON lines and flushes after each one, so the log is
/// complete even if Hisn is interrupted.
pub struct JsonlSink {
    out: BufWriter<File>,
}

impl JsonlSink {
    pub fn create(path: &Path) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let f = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(JsonlSink {
            out: BufWriter::new(f),
        })
    }
}

impl Sink for JsonlSink {
    fn emit(&mut self, ev: &Event) {
        if let Ok(line) = serde_json::to_string(ev) {
            let _ = writeln!(self.out, "{line}");
            let _ = self.out.flush();
        }
    }
}

/// Sends a copy of every event over a channel (used by tests and the demo).
pub struct ChannelSink(pub Sender<Event>);

impl Sink for ChannelSink {
    fn emit(&mut self, ev: &Event) {
        let _ = self.0.send(ev.clone());
    }
}

/// Keeps every event in memory.
#[derive(Clone, Default)]
pub struct MemorySink(pub Arc<Mutex<Vec<Event>>>);

impl Sink for MemorySink {
    fn emit(&mut self, ev: &Event) {
        if let Ok(mut v) = self.0.lock() {
            v.push(ev.clone());
        }
    }
}

/// Fans events out to several sinks.
#[derive(Default)]
pub struct MultiSink(pub Vec<Box<dyn Sink>>);

impl Sink for MultiSink {
    fn emit(&mut self, ev: &Event) {
        for s in &mut self.0 {
            s.emit(ev);
        }
    }
}

/// Read a JSONL log, skipping blank or malformed lines.
pub fn read_jsonl(path: &Path) -> std::io::Result<Vec<Event>> {
    let text = std::fs::read_to_string(path)?;
    Ok(text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonl_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("events.jsonl");
        let mut sink = JsonlSink::create(&p).unwrap();
        let mut ev = Event::new(EventKind::Signal, Severity::High, 42, "x");
        ev.signal = Some(SignalKind::RansomNote);
        ev.weight = Some(50);
        sink.emit(&ev);
        sink.emit(&Event::new(EventKind::Info, Severity::Info, 50, "y"));
        drop(sink);
        let back = read_jsonl(&p).unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].signal, Some(SignalKind::RansomNote));
        assert_eq!(back[0].weight, Some(50));
        assert!(back[1].signal.is_none());
    }

    #[test]
    fn severity_orders() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Info);
    }
}
