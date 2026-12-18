// Hisn - ransomware early warning and response
// Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
// Licensed under the MIT License. See LICENSE in the project root.

//! Standalone HTML incident report built from a JSONL event log.
//!
//! The output is a single file with inline CSS and an inline SVG chart. The
//! only external reference is an optional Google Fonts stylesheet; the page
//! renders fine without it.

use crate::engine::{weight_and_cap, EngineConfig};
use crate::event::{Event, EventKind, ProcessInfo, Severity, SignalKind};
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

fn sev_class(s: Severity) -> &'static str {
    match s {
        Severity::Info => "info",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn fmt_ms(ms: u64) -> String {
    if ms < 1000 {
        format!("+{ms} ms")
    } else {
        format!("+{:.2} s", ms as f64 / 1000.0)
    }
}

fn file_name(p: &str) -> String {
    std::path::Path::new(p)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| p.to_string())
}

/// Summary numbers derived from a log.
#[derive(Debug, Default)]
pub struct Summary {
    pub peak_score: u32,
    pub peak_level: Option<Severity>,
    pub signals: usize,
    pub alerts: usize,
    pub responses: usize,
    pub responses_ok: usize,
    pub files: BTreeMap<String, Vec<SignalKind>>,
    pub processes: BTreeMap<u32, (ProcessInfo, Vec<String>)>,
    pub by_kind: BTreeMap<&'static str, (SignalKind, usize)>,
    pub first_signal_ms: Option<u64>,
    pub first_critical_ms: Option<u64>,
    pub duration_ms: u64,
    pub watched: Option<String>,
}

pub fn summarize(events: &[Event]) -> Summary {
    let mut s = Summary::default();
    for e in events {
        s.duration_ms = s.duration_ms.max(e.t_ms);
        if let Some(sc) = e.score {
            if e.kind != EventKind::SessionEnd {
                s.peak_score = s.peak_score.max(sc);
            }
        }
        if let Some(p) = &e.process {
            s.processes
                .entry(p.pid)
                .or_insert_with(|| (p.clone(), Vec::new()));
        }
        match e.kind {
            EventKind::SessionStart => s.watched = e.path.clone(),
            EventKind::Signal => {
                s.signals += 1;
                s.first_signal_ms.get_or_insert(e.t_ms);
                if let Some(k) = e.signal {
                    s.by_kind.entry(k.id()).or_insert((k, 0)).1 += 1;
                    if let Some(p) = &e.path {
                        s.files.entry(p.clone()).or_default().push(k);
                    }
                }
            }
            EventKind::Alert => {
                s.alerts += 1;
                if s.peak_level.is_none_or(|l| e.severity > l) {
                    s.peak_level = Some(e.severity);
                }
                if e.severity == Severity::Critical {
                    s.first_critical_ms.get_or_insert(e.t_ms);
                }
            }
            EventKind::Response => {
                s.responses += 1;
                if e.ok == Some(true) {
                    s.responses_ok += 1;
                }
                if let Some(p) = &e.process {
                    let action = format!(
                        "{} {}",
                        e.action.clone().unwrap_or_default(),
                        if e.ok == Some(true) { "ok" } else { "failed" }
                    );
                    s.processes
                        .entry(p.pid)
                        .or_insert_with(|| (p.clone(), Vec::new()))
                        .1
                        .push(action);
                }
            }
            _ => {}
        }
    }
    s
}

fn score_chart(events: &[Event], cfg: &EngineConfig) -> String {
    let pts: Vec<(u64, u32)> = events
        .iter()
        .filter(|e| matches!(e.kind, EventKind::Signal | EventKind::Alert))
        .filter_map(|e| e.score.map(|s| (e.t_ms, s)))
        .collect();
    let (w, h, pad_l, pad_b, pad_t, pad_r) = (920.0, 260.0, 46.0, 30.0, 16.0, 16.0);
    if pts.is_empty() {
        return "<p class=\"muted\">No scored signals in this log.</p>".into();
    }
    let t0 = pts.first().map(|p| p.0).unwrap_or(0);
    let t1 = pts.last().map(|p| p.0).unwrap_or(0).max(t0 + 1);
    let max_score = pts
        .iter()
        .map(|p| p.1)
        .max()
        .unwrap_or(0)
        .max(cfg.critical + 20) as f64;
    let x = |t: u64| pad_l + (t - t0) as f64 / (t1 - t0) as f64 * (w - pad_l - pad_r);
    let y = |s: f64| pad_t + (1.0 - s / max_score) * (h - pad_t - pad_b);

    let mut svg = String::new();
    let _ = write!(
        svg,
        "<svg viewBox=\"0 0 {w} {h}\" class=\"chart\" role=\"img\" aria-label=\"Score over time\">"
    );
    for (label, val, class) in [
        ("medium", cfg.medium, "t-medium"),
        ("high", cfg.high, "t-high"),
        ("critical", cfg.critical, "t-critical"),
    ] {
        let yy = y(val as f64);
        let _ = write!(
            svg,
            "<line x1=\"{pad_l}\" x2=\"{}\" y1=\"{yy:.1}\" y2=\"{yy:.1}\" class=\"{class}\"/>\
             <text x=\"{}\" y=\"{:.1}\" class=\"tlabel {class}\" text-anchor=\"end\">{label} {val}</text>",
            w - pad_r,
            w - pad_r - 4.0,
            yy - 5.0
        );
    }
    let _ = write!(
        svg,
        "<line x1=\"{pad_l}\" x2=\"{pad_l}\" y1=\"{pad_t}\" y2=\"{}\" class=\"axis\"/>\
         <line x1=\"{pad_l}\" x2=\"{}\" y1=\"{}\" y2=\"{}\" class=\"axis\"/>",
        h - pad_b,
        w - pad_r,
        h - pad_b,
        h - pad_b
    );
    let mut path = String::new();
    let mut area = format!("M{:.1},{:.1} ", x(pts[0].0), y(0.0));
    let mut prev_y = y(0.0);
    for (i, (t, s)) in pts.iter().enumerate() {
        let (xx, yy) = (x(*t), y(*s as f64));
        if i == 0 {
            let _ = write!(path, "M{xx:.1},{prev_y:.1} L{xx:.1},{yy:.1} ");
        } else {
            let _ = write!(path, "L{xx:.1},{prev_y:.1} L{xx:.1},{yy:.1} ");
        }
        let _ = write!(area, "L{xx:.1},{prev_y:.1} L{xx:.1},{yy:.1} ");
        prev_y = yy;
    }
    let last_x = x(pts.last().unwrap().0);
    let _ = write!(area, "L{last_x:.1},{:.1} Z", y(0.0));
    let _ = write!(
        svg,
        "<defs><linearGradient id=\"g\" x1=\"0\" x2=\"0\" y1=\"0\" y2=\"1\">\
         <stop offset=\"0\" stop-color=\"#C8F58A\" stop-opacity=\"0.35\"/>\
         <stop offset=\"1\" stop-color=\"#22C9A0\" stop-opacity=\"0.02\"/></linearGradient></defs>\
         <path d=\"{area}\" fill=\"url(#g)\"/><path d=\"{path}\" class=\"line\"/>"
    );
    for (t, s) in &pts {
        let class = if *s >= cfg.critical {
            "dot critical"
        } else if *s >= cfg.high {
            "dot high"
        } else {
            "dot"
        };
        let _ = write!(
            svg,
            "<circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"3.2\" class=\"{class}\"><title>{} score {s}</title></circle>",
            x(*t),
            y(*s as f64),
            fmt_ms(*t)
        );
    }
    let _ = write!(
        svg,
        "<text x=\"{pad_l}\" y=\"{}\" class=\"tick\">{}</text>\
         <text x=\"{}\" y=\"{}\" class=\"tick\" text-anchor=\"end\">{}</text></svg>",
        h - 10.0,
        fmt_ms(t0),
        w - pad_r,
        h - 10.0,
        fmt_ms(t1)
    );
    svg
}

const CSS: &str = r#"
:root{--bg:#040705;--panel:#0C120E;--panel2:#101A14;--line:#1C2B22;--text:#DDE8E0;--muted:#7C8F84;
--lime:#C8F58A;--teal:#22C9A0;--critical:#FF7A6B;--high:#FFC861;--medium:#9FD8FF}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--text);
font-family:"Inter",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-size:15px;line-height:1.5}
body{background:radial-gradient(1200px 500px at 10% -10%,#0F3B2C55,transparent),radial-gradient(900px 400px at 110% 0%,#C8F58A14,transparent),var(--bg)}
.wrap{max-width:1180px;margin:0 auto;padding:40px 28px 64px}
code,.mono{font-family:"JetBrains Mono",ui-monospace,Consolas,monospace;font-size:.86em}
header{display:flex;justify-content:space-between;align-items:flex-end;gap:24px;flex-wrap:wrap;
border-bottom:1px solid var(--line);padding-bottom:22px;margin-bottom:28px}
.brand{display:flex;align-items:center;gap:14px}
.mark{width:46px;height:46px;border-radius:12px;background:linear-gradient(135deg,#0F3B2C,#040705);
border:1px solid #2A4A39;display:grid;place-items:center;color:var(--lime);font-weight:800;font-size:20px}
h1{margin:0;font-size:26px;letter-spacing:.2px}
h1 span{color:var(--lime)}
.sub{color:var(--muted);font-size:13px}
h2{font-size:15px;text-transform:uppercase;letter-spacing:1.6px;color:var(--teal);margin:36px 0 14px}
.verdict{border-radius:16px;padding:22px 24px;border:1px solid var(--line);background:var(--panel);
display:flex;gap:18px;align-items:center}
.verdict .big{font-size:13px;font-weight:800;letter-spacing:1.4px;padding:6px 12px;border-radius:999px;color:#040705;white-space:nowrap}
.verdict.critical{border-color:#FF7A6B55;box-shadow:0 0 0 1px #FF7A6B22,0 20px 60px -30px #FF7A6B66}
.verdict.high{border-color:#FFC86155}
.verdict p{margin:0}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:14px;margin-top:18px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px 18px}
.card .k{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:1.2px}
.card .v{font-size:28px;font-weight:700;margin-top:4px;color:var(--lime)}
.card .v.crit{color:var(--critical)}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:18px 20px}
.chart{width:100%;height:auto;display:block}
.chart .axis{stroke:#2A3B31;stroke-width:1}
.chart .line{fill:none;stroke:var(--lime);stroke-width:2.2}
.chart .dot{fill:var(--teal)}.chart .dot.high{fill:var(--high)}.chart .dot.critical{fill:var(--critical)}
.chart line.t-medium{stroke:#9FD8FF55;stroke-dasharray:4 5}.chart line.t-high{stroke:#FFC86166;stroke-dasharray:4 5}
.chart line.t-critical{stroke:#FF7A6B88;stroke-dasharray:4 5}
.chart .tlabel{font-size:11px;font-family:"JetBrains Mono",monospace}
.chart text.t-medium{fill:#9FD8FF}.chart text.t-high{fill:var(--high)}.chart text.t-critical{fill:var(--critical)}
.chart .tick{fill:var(--muted);font-size:11px;font-family:"JetBrains Mono",monospace}
.bars{display:grid;gap:10px}
.bar{display:grid;grid-template-columns:240px 1fr 90px;gap:14px;align-items:center}
.bar .track{height:10px;background:#16231B;border-radius:99px;overflow:hidden}
.bar .fill{height:100%;background:linear-gradient(90deg,var(--teal),var(--lime));border-radius:99px}
.bar .n{color:var(--muted);font-size:13px;text-align:right}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th{text-align:left;color:var(--muted);font-weight:600;font-size:11.5px;text-transform:uppercase;letter-spacing:1.1px;
padding:10px 10px;border-bottom:1px solid var(--line)}
td{padding:9px 10px;border-bottom:1px solid #121D16;vertical-align:top}
tr:hover td{background:#0F1912}
.pill{display:inline-block;font-size:11px;font-weight:700;letter-spacing:.8px;padding:2px 9px;border-radius:999px;border:1px solid}
.pill.critical{color:var(--critical);border-color:#FF7A6B66;background:#FF7A6B14}
.pill.high{color:var(--high);border-color:#FFC86166;background:#FFC86112}
.pill.medium{color:var(--medium);border-color:#9FD8FF55;background:#9FD8FF10}
.pill.info{color:var(--teal);border-color:#22C9A055;background:#22C9A010}
.bg-critical{background:var(--critical)}.bg-high{background:var(--high)}.bg-medium{background:var(--medium)}.bg-info{background:var(--teal)}
.kind{color:var(--muted);font-size:12px}
.muted{color:var(--muted)}
.tags span{display:inline-block;margin:0 6px 4px 0;font-size:11.5px;color:var(--lime);background:#C8F58A12;border:1px solid #C8F58A33;border-radius:6px;padding:1px 7px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:18px}
@media(max-width:860px){.grid2{grid-template-columns:1fr}.bar{grid-template-columns:1fr}}
footer{margin-top:48px;color:var(--muted);font-size:12.5px;border-top:1px solid var(--line);padding-top:18px}
footer a{color:var(--teal)}
"#;

/// Render a complete HTML report.
pub fn render(events: &[Event], title: &str, source: &str) -> String {
    let cfg = EngineConfig::default();
    let s = summarize(events);
    let level = s.peak_level.unwrap_or(Severity::Info);
    let mut h = String::new();
    let generated = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    let _ = write!(
        h,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{}</title>\
<link rel=\"preconnect\" href=\"https://fonts.googleapis.com\">\
<link href=\"https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700;800&family=JetBrains+Mono:wght@400;600&display=swap\" rel=\"stylesheet\">\
<style>{CSS}</style></head><body><div class=\"wrap\">",
        esc(title)
    );

    let _ = write!(
        h,
        "<header><div class=\"brand\"><div class=\"mark\">H</div><div>\
<h1><span>Hisn</span> incident report</h1>\
<div class=\"sub\">{}</div></div></div>\
<div class=\"sub\" style=\"text-align:right\">Generated {}<br>Source <code>{}</code></div></header>",
        esc(title),
        esc(&generated),
        esc(source)
    );

    let verdict = match level {
        Severity::Critical => "Ransomware-like activity reached the critical threshold.",
        Severity::High => "Strong ransomware indicators were seen, below the critical threshold.",
        Severity::Medium => "Some suspicious file activity was seen.",
        Severity::Info => "No alert was raised in this session.",
    };
    let response_line = if s.responses_ok > 0 {
        format!(
            " Hisn responded {} time(s) and stopped the attributed process.",
            s.responses_ok
        )
    } else if s.responses > 0 {
        " A response was attempted but did not succeed.".to_string()
    } else {
        String::new()
    };
    let ttc = match (s.first_signal_ms, s.first_critical_ms) {
        (Some(a), Some(b)) => format!(
            " Critical was reached {} after the first signal.",
            fmt_ms(b.saturating_sub(a)).trim_start_matches('+')
        ),
        _ => String::new(),
    };
    let _ = write!(
        h,
        "<div class=\"verdict {cls}\"><span class=\"big bg-{cls}\">{label}</span><p>{verdict}{ttc}{response_line}</p></div>",
        cls = sev_class(level),
        label = if s.peak_level.is_some() {
            level.label()
        } else {
            "CLEAR"
        },
    );

    let crit = if level == Severity::Critical {
        " crit"
    } else {
        ""
    };
    let _ = write!(
        h,
        "<div class=\"cards\">\
<div class=\"card\"><div class=\"k\">Peak score</div><div class=\"v{crit}\">{}</div></div>\
<div class=\"card\"><div class=\"k\">Signals</div><div class=\"v\">{}</div></div>\
<div class=\"card\"><div class=\"k\">Files affected</div><div class=\"v\">{}</div></div>\
<div class=\"card\"><div class=\"k\">Processes</div><div class=\"v\">{}</div></div>\
<div class=\"card\"><div class=\"k\">Responses</div><div class=\"v\">{}</div></div>\
<div class=\"card\"><div class=\"k\">Session</div><div class=\"v\">{:.1}s</div></div></div>",
        s.peak_score,
        s.signals,
        s.files.len(),
        s.processes.len(),
        s.responses,
        s.duration_ms as f64 / 1000.0
    );

    let _ = write!(
        h,
        "<h2>Score over time</h2><div class=\"panel\">{}</div>",
        score_chart(events, &cfg)
    );

    // Signal breakdown.
    let max_n = s.by_kind.values().map(|v| v.1).max().unwrap_or(1).max(1);
    let mut bars = String::new();
    for k in SignalKind::ALL {
        if let Some((_, n)) = s.by_kind.get(k.id()) {
            let (w, cap) = weight_and_cap(k);
            let _ = write!(
                bars,
                "<div class=\"bar\"><div>{}<div class=\"kind mono\">{}, weight {w}, cap {cap}</div></div>\
<div class=\"track\"><div class=\"fill\" style=\"width:{:.0}%\"></div></div><div class=\"n\">{n} hit(s)</div></div>",
                esc(k.title()),
                k.id(),
                (*n as f64 / max_n as f64 * 100.0).max(3.0)
            );
        }
    }
    if bars.is_empty() {
        bars = "<p class=\"muted\">No signals.</p>".into();
    }
    let _ = write!(
        h,
        "<h2>Signals</h2><div class=\"panel\"><div class=\"bars\">{bars}</div></div>"
    );

    // Processes and files side by side.
    let mut procs = String::new();
    for (pid, (p, actions)) in &s.processes {
        let _ = write!(
            procs,
            "<tr><td class=\"mono\">{pid}</td><td><b>{}</b><div class=\"kind mono\">{}</div>\
<div class=\"kind mono\">{}</div></td><td>{}</td></tr>",
            esc(&p.name),
            esc(p.exe.as_deref().unwrap_or("")),
            esc(p.cmdline.as_deref().unwrap_or("")),
            if actions.is_empty() {
                "<span class=\"muted\">attributed</span>".to_string()
            } else {
                esc(&actions.join(", "))
            }
        );
    }
    if procs.is_empty() {
        procs = "<tr><td colspan=\"3\" class=\"muted\">No process was attributed. File attribution needs the file to still be open (Windows only).</td></tr>".into();
    }
    let mut files = String::new();
    for (path, kinds) in &s.files {
        let mut uniq: Vec<&str> = kinds.iter().map(|k| k.id()).collect();
        uniq.dedup();
        let tags: String = uniq.iter().map(|k| format!("<span>{k}</span>")).collect();
        let _ = write!(
            files,
            "<tr><td><b>{}</b><div class=\"kind mono\">{}</div></td><td class=\"tags\">{tags}</td></tr>",
            esc(&file_name(path)),
            esc(path)
        );
    }
    if files.is_empty() {
        files = "<tr><td colspan=\"2\" class=\"muted\">No files.</td></tr>".into();
    }
    let _ = write!(
        h,
        "<div class=\"grid2\"><div><h2>Attributed processes</h2><div class=\"panel\"><table>\
<tr><th>PID</th><th>Process</th><th>Action</th></tr>{procs}</table></div></div>\
<div><h2>Affected files</h2><div class=\"panel\"><table><tr><th>File</th><th>Signals</th></tr>{files}</table></div></div></div>"
    );

    // Timeline.
    let mut rows = String::new();
    for e in events {
        let kind = match e.kind {
            EventKind::SessionStart => "session start",
            EventKind::SessionEnd => "session end",
            EventKind::Info => "info",
            EventKind::Signal => "signal",
            EventKind::Alert => "alert",
            EventKind::Response => "response",
        };
        let what = match (e.signal, e.kind) {
            (Some(k), _) => k.id().to_string(),
            (None, EventKind::Response) => e.action.clone().unwrap_or_default(),
            _ => String::new(),
        };
        let file = e
            .path
            .as_deref()
            .filter(|_| e.kind != EventKind::SessionStart)
            .map(file_name)
            .unwrap_or_default();
        let proc_ = e
            .process
            .as_ref()
            .map(|p| format!("<div class=\"kind\">{}</div>", esc(&p.short())))
            .unwrap_or_default();
        let _ = write!(
            rows,
            "<tr><td class=\"mono\">{}</td><td><span class=\"pill {}\">{}</span></td>\
<td>{kind}<div class=\"kind mono\">{}</div></td><td class=\"mono\">{}</td><td>{}{proc_}</td><td class=\"mono\">{}</td></tr>",
            fmt_ms(e.t_ms),
            sev_class(e.severity),
            e.severity.label(),
            esc(&what),
            esc(&file),
            esc(&e.message),
            e.score.map(|v| v.to_string()).unwrap_or_default()
        );
    }
    let _ = write!(
        h,
        "<h2>Timeline</h2><div class=\"panel\"><table><tr><th>Time</th><th>Severity</th><th>Event</th>\
<th>File</th><th>Detail</th><th>Score</th></tr>{rows}</table></div>"
    );

    let watched = s
        .watched
        .as_deref()
        .map(|w| format!("Watched: <code>{}</code>. ", esc(w)))
        .unwrap_or_default();
    let _ = writeln!(
        h,
        "<footer>{watched}Thresholds: medium {}, high {}, critical {} within a {}s window. \
Hisn is a user-mode early warning tool. It reduces damage, it is not a full EDR and cannot stop kernel-level malware.<br>\
Generated by <a href=\"https://github.com/RiyadhAlotaibi/Hisn\">Hisn</a> v{}.</footer></div></body></html>",
        cfg.medium,
        cfg.high,
        cfg.critical,
        cfg.window.as_secs(),
        env!("CARGO_PKG_VERSION")
    );
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_events() -> Vec<Event> {
        let mut v = vec![Event::new(
            EventKind::SessionStart,
            Severity::Info,
            0,
            "start",
        )];
        let mut s = Event::new(EventKind::Signal, Severity::High, 120, "renamed to .locked");
        s.signal = Some(SignalKind::KnownRansomExtension);
        s.path = Some("C:/x/<b>evil</b>.docx.locked".into());
        s.score = Some(35);
        v.push(s);
        let mut a = Event::new(EventKind::Alert, Severity::Critical, 300, "score 120");
        a.score = Some(120);
        v.push(a);
        let mut r = Event::new(EventKind::Response, Severity::Critical, 310, "killed");
        r.ok = Some(true);
        r.action = Some("kill".into());
        r.process = Some(ProcessInfo {
            pid: 42,
            name: "evil.exe".into(),
            exe: None,
            cmdline: None,
        });
        v.push(r);
        v
    }

    #[test]
    fn summary_counts() {
        let s = summarize(&sample_events());
        assert_eq!(s.signals, 1);
        assert_eq!(s.alerts, 1);
        assert_eq!(s.peak_score, 120);
        assert_eq!(s.peak_level, Some(Severity::Critical));
        assert_eq!(s.responses_ok, 1);
        assert_eq!(s.processes.len(), 1);
    }

    #[test]
    fn html_is_escaped_and_complete() {
        let html = render(&sample_events(), "Test", "events.jsonl");
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("&lt;b&gt;evil&lt;/b&gt;"));
        assert!(!html.contains("<b>evil</b>"));
        assert!(html.contains("CRITICAL"));
        assert!(html.trim_end().ends_with("</html>"));
    }
}
