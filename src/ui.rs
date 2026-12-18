// Hisn - ransomware early warning and response
// Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
// Licensed under the MIT License. See LICENSE in the project root.

//! Live terminal output in the Hisn colour scheme.

use crate::event::{Event, EventKind, Severity, Sink};
use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, Ordering};

static COLOR: AtomicBool = AtomicBool::new(false);

pub const LIME: (u8, u8, u8) = (0xC8, 0xF5, 0x8A);
pub const TEAL: (u8, u8, u8) = (0x22, 0xC9, 0xA0);
pub const CRITICAL: (u8, u8, u8) = (0xFF, 0x7A, 0x6B);
pub const HIGH: (u8, u8, u8) = (0xFF, 0xC8, 0x61);
pub const MEDIUM: (u8, u8, u8) = (0x9F, 0xD8, 0xFF);
pub const DIM: (u8, u8, u8) = (0x7C, 0x8F, 0x84);
pub const TEXT: (u8, u8, u8) = (0xDD, 0xE8, 0xE0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

/// Decide once whether to colour output.
pub fn init(choice: ColorChoice) {
    let on = match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => {
            std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
        }
    };
    if on {
        enable_vt();
    }
    COLOR.store(on, Ordering::Relaxed);
}

#[cfg(windows)]
fn enable_vt() {
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
        STD_OUTPUT_HANDLE,
    };
    // SAFETY: plain Win32 console calls on the process's own stdout handle.
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut mode = 0u32;
        if GetConsoleMode(h, &mut mode) != 0 {
            SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
}

#[cfg(not(windows))]
fn enable_vt() {}

pub fn color_enabled() -> bool {
    COLOR.load(Ordering::Relaxed)
}

/// Paint text in a 24-bit foreground colour (no-op when colour is off).
pub fn paint(s: &str, rgb: (u8, u8, u8)) -> String {
    if color_enabled() {
        format!("\x1b[38;2;{};{};{}m{}\x1b[0m", rgb.0, rgb.1, rgb.2, s)
    } else {
        s.to_string()
    }
}

pub fn bold(s: &str, rgb: (u8, u8, u8)) -> String {
    if color_enabled() {
        format!("\x1b[1;38;2;{};{};{}m{}\x1b[0m", rgb.0, rgb.1, rgb.2, s)
    } else {
        s.to_string()
    }
}

/// White-on-colour badge used for alert lines.
pub fn badge(s: &str, bg: (u8, u8, u8)) -> String {
    if color_enabled() {
        format!(
            "\x1b[1;38;2;4;7;5;48;2;{};{};{}m {} \x1b[0m",
            bg.0, bg.1, bg.2, s
        )
    } else {
        format!("[{s}]")
    }
}

pub fn severity_color(s: Severity) -> (u8, u8, u8) {
    match s {
        Severity::Info => TEAL,
        Severity::Medium => MEDIUM,
        Severity::High => HIGH,
        Severity::Critical => CRITICAL,
    }
}

/// Remove ANSI escape sequences (used when saving demo transcripts).
pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c2 in chars.by_ref() {
                if c2.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub fn banner(subtitle: &str) {
    println!();
    println!(
        "  {}  {}",
        bold("HISN", LIME),
        paint("ransomware early warning and response", TEAL)
    );
    println!(
        "  {}",
        paint(
            &format!("v{}  {}", env!("CARGO_PKG_VERSION"), subtitle),
            DIM
        )
    );
    println!();
}

pub fn kv(key: &str, value: &str) {
    println!("  {:<10} {}", paint(key, DIM), paint(value, TEXT));
}

pub fn note(msg: &str) {
    println!("  {} {}", paint(">", LIME), msg);
}

pub fn warn(msg: &str) {
    println!("  {} {}", paint("!", HIGH), paint(msg, HIGH));
}

pub fn error(msg: &str) {
    eprintln!("  {} {}", paint("x", CRITICAL), paint(msg, CRITICAL));
}

fn clock(ts: &str) -> String {
    // "2026-12-18T10:11:12.345+03:00" -> "10:11:12.345"
    ts.get(11..23).unwrap_or(ts).to_string()
}

fn short_path(p: &str) -> String {
    let name = std::path::Path::new(p)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| p.to_string());
    if name.chars().count() > 34 {
        let cut: String = name.chars().take(31).collect();
        format!("{cut}...")
    } else {
        name
    }
}

/// Prints events as they happen.
pub struct TerminalSink {
    pub verbose: bool,
}

impl Sink for TerminalSink {
    fn emit(&mut self, ev: &Event) {
        let t = paint(&clock(&ev.ts), DIM);
        let sev = ev.severity;
        let col = severity_color(sev);
        match ev.kind {
            EventKind::Signal => {
                let sig = ev.signal.map(|s| s.id()).unwrap_or("signal");
                let path = ev.path.as_deref().map(short_path).unwrap_or_default();
                let score = ev.score.map(|s| format!("score {s}")).unwrap_or_default();
                println!(
                    "  {t}  {:<8}  {:<22}  {:<34}  {}  {}",
                    paint(sev.label(), col),
                    paint(sig, TEXT),
                    paint(&path, TEXT),
                    paint(&ev.message, DIM),
                    paint(&score, LIME),
                );
            }
            EventKind::Alert => {
                let label = format!("{} ALERT", sev.label());
                println!("  {t}  {}  {}", badge(&label, col), bold(&ev.message, col));
            }
            EventKind::Response => {
                let ok = ev.ok.unwrap_or(false);
                let mark = if ok { "done" } else { "failed" };
                println!(
                    "  {t}  {}  {} {}",
                    badge("RESPONSE", if ok { LIME } else { CRITICAL }),
                    bold(&ev.message, if ok { LIME } else { CRITICAL }),
                    paint(&format!("({mark})"), DIM)
                );
            }
            EventKind::Info | EventKind::SessionStart | EventKind::SessionEnd => {
                if self.verbose || ev.kind != EventKind::Info || sev > Severity::Info {
                    println!("  {t}  {}", paint(&ev.message, TEAL));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ansi_removes_sequences() {
        let s = "\x1b[1;38;2;1;2;3mHISN\x1b[0m ok";
        assert_eq!(strip_ansi(s), "HISN ok");
    }

    #[test]
    fn clock_extracts_time() {
        assert_eq!(clock("2026-12-18T10:11:12.345+03:00"), "10:11:12.345");
    }
}
