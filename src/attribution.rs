// Hisn - ransomware early warning and response
// Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
// Licensed under the MIT License. See LICENSE in the project root.

//! Working out which process is behind a change.
//!
//! On Windows Hisn asks the Restart Manager which processes currently hold a
//! handle to a file (the same API installers use to find "files in use").
//! Windows often reports a write only after the writer closes the file, so
//! asking about the file that triggered a signal is usually too late. Hisn
//! therefore also sweeps the folder of every signal: it records which
//! process has which file open right now, and when one of those files later
//! turns out encrypted, the recorded holder is attributed. A process is only
//! blamed for files it was actually seen holding open. Hisn also polls the
//! process list for backup-destroying commands, which identifies the
//! responsible process directly. On other platforms file attribution
//! reports "unknown".

use crate::event::ProcessInfo;
use crate::heuristics::{self, CommandRule};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// PIDs of processes that currently have `path` open. Excludes Hisn itself.
pub fn who_has_open(path: &Path) -> Vec<u32> {
    who_has_any_open(&[path])
}

/// PIDs of processes that currently have at least one of `paths` open, in
/// one Restart Manager session. Excludes Hisn itself.
#[cfg(windows)]
pub fn who_has_any_open(paths: &[&Path]) -> Vec<u32> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::RestartManager::{
        RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
        RM_PROCESS_INFO,
    };
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_MORE_DATA: u32 = 234;

    let mut pids = Vec::new();
    if paths.is_empty() {
        return pids;
    }
    let wide: Vec<Vec<u16>> = paths
        .iter()
        .map(|p| {
            p.as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        })
        .collect();
    let ptrs: Vec<*const u16> = wide.iter().map(|w| w.as_ptr()).collect();
    let mut session = 0u32;
    let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
    let me = std::process::id();
    // SAFETY: buffers are sized per the Restart Manager documentation and
    // outlive each call; the session is always ended.
    unsafe {
        if RmStartSession(&mut session, 0, key.as_mut_ptr()) != ERROR_SUCCESS {
            return pids;
        }
        if RmRegisterResources(
            session,
            ptrs.len() as u32,
            ptrs.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        ) == ERROR_SUCCESS
        {
            let mut needed = 0u32;
            let mut count = 0u32;
            let mut reasons = 0u32;
            let mut infos: Vec<RM_PROCESS_INFO> = Vec::new();
            let mut rc = RmGetList(
                session,
                &mut needed,
                &mut count,
                std::ptr::null_mut(),
                &mut reasons,
            );
            if rc == ERROR_MORE_DATA && needed > 0 {
                infos.resize(needed as usize + 4, RM_PROCESS_INFO::default());
                count = infos.len() as u32;
                rc = RmGetList(
                    session,
                    &mut needed,
                    &mut count,
                    infos.as_mut_ptr(),
                    &mut reasons,
                );
            }
            if rc == ERROR_SUCCESS {
                for info in infos.iter().take(count as usize) {
                    let pid = info.Process.dwProcessId;
                    if pid != me && pid != 0 && !pids.contains(&pid) {
                        pids.push(pid);
                    }
                }
            }
        }
        RmEndSession(session);
    }
    pids
}

/// File attribution is not implemented outside Windows.
#[cfg(not(windows))]
pub fn who_has_any_open(_paths: &[&Path]) -> Vec<u32> {
    Vec::new()
}

/// Find which of `files` are open by another process, and by whom, using
/// one query for the whole set and bisection only where something is open.
pub fn find_holders(files: &[PathBuf]) -> Vec<(PathBuf, Vec<u32>)> {
    let mut out = Vec::new();
    bisect(files, &mut out);
    out
}

fn bisect(files: &[PathBuf], out: &mut Vec<(PathBuf, Vec<u32>)>) {
    if files.is_empty() {
        return;
    }
    let refs: Vec<&Path> = files.iter().map(|p| p.as_path()).collect();
    let pids = who_has_any_open(&refs);
    if pids.is_empty() {
        return;
    }
    if files.len() == 1 {
        out.push((files[0].clone(), pids));
        return;
    }
    let mid = files.len() / 2;
    bisect(&files[..mid], out);
    bisect(&files[mid..], out);
}

/// Cached access to the process table.
pub struct ProcTable {
    sys: Option<System>,
}

impl Default for ProcTable {
    fn default() -> Self {
        Self::new()
    }
}

fn refresh_kind() -> ProcessRefreshKind {
    ProcessRefreshKind::nothing()
        .with_cmd(UpdateKind::OnlyIfNotSet)
        .with_exe(UpdateKind::OnlyIfNotSet)
}

impl ProcTable {
    pub fn new() -> Self {
        ProcTable {
            sys: System::new().ok(),
        }
    }

    /// Name, image path and command line of a PID, when visible.
    pub fn describe(&mut self, pid: u32) -> ProcessInfo {
        let mut info = ProcessInfo {
            pid,
            name: "unknown".into(),
            exe: None,
            cmdline: None,
        };
        let Some(sys) = self.sys.as_mut() else {
            return info;
        };
        let p = Pid::from_u32(pid);
        sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[p]), true, refresh_kind());
        if let Some(proc_) = sys.process(p) {
            info.name = proc_.name().to_string_lossy().to_string();
            info.exe = proc_.exe().map(|e| e.display().to_string());
            let cmd: Vec<String> = proc_
                .cmd()
                .iter()
                .map(|a| a.to_string_lossy().to_string())
                .collect();
            if !cmd.is_empty() {
                info.cmdline = Some(cmd.join(" "));
            }
        }
        info
    }

    /// Parent chain of a PID (closest first), used to protect the shell that
    /// launched Hisn.
    pub fn ancestors(&mut self, pid: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let Some(sys) = self.sys.as_mut() else {
            return out;
        };
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing(),
        );
        let mut cur = Pid::from_u32(pid);
        for _ in 0..16 {
            match sys.process(cur).and_then(|p| p.parent()) {
                Some(parent) if !out.contains(&parent.as_u32()) => {
                    out.push(parent.as_u32());
                    cur = parent;
                }
                _ => break,
            }
        }
        out
    }

    /// Processes whose command line matches a backup-destroying rule. PIDs in
    /// `seen` are skipped and newly reported PIDs are added to it.
    pub fn scan_suspicious(
        &mut self,
        seen: &mut HashSet<u32>,
    ) -> Vec<(ProcessInfo, &'static CommandRule)> {
        let mut hits = Vec::new();
        let Some(sys) = self.sys.as_mut() else {
            return hits;
        };
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind());
        for (pid, p) in sys.processes() {
            let pid = pid.as_u32();
            if seen.contains(&pid) {
                continue;
            }
            let cmd: Vec<String> = p
                .cmd()
                .iter()
                .map(|a| a.to_string_lossy().to_string())
                .collect();
            if cmd.is_empty() {
                continue;
            }
            let line = cmd.join(" ");
            if let Some(rule) = heuristics::match_command(&line) {
                seen.insert(pid);
                hits.push((
                    ProcessInfo {
                        pid,
                        name: p.name().to_string_lossy().to_string(),
                        exe: p.exe().map(|e| e.display().to_string()),
                        cmdline: Some(line),
                    },
                    rule,
                ));
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describe_self() {
        let mut t = ProcTable::new();
        let me = t.describe(std::process::id());
        assert_eq!(me.pid, std::process::id());
        assert_ne!(me.name, "unknown");
    }

    #[cfg(windows)]
    #[test]
    fn restart_manager_excludes_self() {
        // A file that only we hold open: Hisn excludes itself, so the list
        // must be empty and the call must not fail.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("held.txt");
        std::fs::write(&p, b"x").unwrap();
        let _f = std::fs::File::open(&p).unwrap();
        assert!(who_has_open(&p).is_empty());
    }
}
