// Hisn - ransomware early warning and response
// Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
// Licensed under the MIT License. See LICENSE in the project root.

//! Responses to a critical detection: alert only, suspend, or kill.
//!
//! Hisn never acts on itself, its parent shell chain, or a fixed list of
//! operating system processes, whatever the score says.

use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ResponseMode {
    /// Report only. Nothing is stopped.
    Alert,
    /// Suspend every thread of the attributed process (it can be resumed).
    Suspend,
    /// Terminate the attributed process.
    Kill,
}

impl ResponseMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ResponseMode::Alert => "alert",
            ResponseMode::Suspend => "suspend",
            ResponseMode::Kill => "kill",
        }
    }
}

/// Process image names that are never suspended or killed.
pub const PROTECTED_NAMES: &[&str] = &[
    "system",
    "idle",
    "registry",
    "memory compression",
    "secure system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "explorer.exe",
    "sihost.exe",
    "ctfmon.exe",
    "conhost.exe",
    "taskhostw.exe",
    "spoolsv.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "searchindexer.exe",
    "trustedinstaller.exe",
    "wmiprvse.exe",
    "init",
    "systemd",
    "launchd",
    "kthreadd",
    "sshd",
    "loginwindow",
    "windowserver",
];

/// Decides whether a PID may be acted on.
#[derive(Debug, Clone, Default)]
pub struct Guard {
    protected_pids: HashSet<u32>,
    /// When set, only these PIDs may be acted on (used by `hisn demo` so the
    /// response can only ever hit the simulator it launched).
    pub allow_only: Option<HashSet<u32>>,
}

impl Guard {
    /// Protect Hisn itself, PIDs 0 to 4 and the given ancestor chain.
    pub fn new(ancestors: &[u32]) -> Self {
        let mut protected_pids: HashSet<u32> = (0..=4).collect();
        protected_pids.insert(std::process::id());
        protected_pids.extend(ancestors.iter().copied());
        Guard {
            protected_pids,
            allow_only: None,
        }
    }

    /// `Err(reason)` if the process must not be touched.
    pub fn check(&self, pid: u32, name: &str) -> Result<(), String> {
        if self.protected_pids.contains(&pid) {
            return Err("protected process (Hisn, its parent chain or kernel)".into());
        }
        let lower = name.to_ascii_lowercase();
        if PROTECTED_NAMES.contains(&lower.as_str()) {
            return Err(format!("{name} is on the protected list"));
        }
        if let Some(allow) = &self.allow_only {
            if !allow.contains(&pid) {
                return Err("outside the allowed set for this session".into());
            }
        }
        Ok(())
    }
}

/// Carry out a response. Returns a human readable result.
pub fn act(mode: ResponseMode, pid: u32) -> Result<String, String> {
    match mode {
        ResponseMode::Alert => Ok("alert only".into()),
        ResponseMode::Suspend => suspend(pid),
        ResponseMode::Kill => kill(pid),
    }
}

#[cfg(windows)]
fn suspend(pid: u32) -> Result<String, String> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, SuspendThread, THREAD_SUSPEND_RESUME};

    let mut suspended = 0u32;
    let mut failed = 0u32;
    // SAFETY: Toolhelp snapshot iteration with a correctly sized entry; every
    // handle opened here is closed before returning.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snap == INVALID_HANDLE_VALUE {
            return Err("could not snapshot threads".into());
        }
        let mut te: THREADENTRY32 = std::mem::zeroed();
        te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut ok = Thread32First(snap, &mut te);
        while ok != 0 {
            if te.th32OwnerProcessID == pid {
                let h = OpenThread(THREAD_SUSPEND_RESUME, 0, te.th32ThreadID);
                if h.is_null() {
                    failed += 1;
                } else {
                    if SuspendThread(h) == u32::MAX {
                        failed += 1;
                    } else {
                        suspended += 1;
                    }
                    CloseHandle(h);
                }
            }
            ok = Thread32Next(snap, &mut te);
        }
        CloseHandle(snap);
    }
    if suspended > 0 {
        Ok(format!("suspended {suspended} thread(s)"))
    } else if failed > 0 {
        Err(format!(
            "access denied on {failed} thread(s), try running elevated"
        ))
    } else {
        Err("process not found".into())
    }
}

#[cfg(windows)]
fn kill(pid: u32) -> Result<String, String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    // SAFETY: the handle is checked for null and closed after use.
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h.is_null() {
            return Err("could not open process (gone, or access denied)".into());
        }
        let ok = TerminateProcess(h, 0xDEAD);
        CloseHandle(h);
        if ok != 0 {
            Ok("terminated".into())
        } else {
            Err("TerminateProcess failed".into())
        }
    }
}

#[cfg(not(windows))]
fn signal(pid: u32, sig: sysinfo::Signal) -> Result<String, String> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let mut sys = System::new().map_err(|e| e.to_string())?;
    let p = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[p]),
        true,
        ProcessRefreshKind::nothing(),
    );
    match sys.process(p).and_then(|proc_| proc_.kill_with(sig)) {
        Some(true) => Ok(format!("sent {sig:?}")),
        Some(false) => Err(format!("sending {sig:?} failed")),
        None => Err("process not found or signal unsupported".into()),
    }
}

#[cfg(not(windows))]
fn suspend(pid: u32) -> Result<String, String> {
    signal(pid, sysinfo::Signal::Stop)
}

#[cfg(not(windows))]
fn kill(pid: u32) -> Result<String, String> {
    signal(pid, sysinfo::Signal::Kill)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_protects_self_and_system() {
        let g = Guard::new(&[1234]);
        assert!(g.check(std::process::id(), "anything").is_err());
        assert!(g.check(4, "System").is_err());
        assert!(g.check(1234, "pwsh.exe").is_err());
        assert!(g.check(9999, "csrss.exe").is_err());
        assert!(g.check(9999, "LSASS.EXE").is_err());
        assert!(g.check(9999, "evil.exe").is_ok());
    }

    #[test]
    fn guard_allow_only() {
        let mut g = Guard::new(&[]);
        g.allow_only = Some([4242].into_iter().collect());
        assert!(g.check(4242, "hisn-sim").is_ok());
        assert!(g.check(4243, "evil.exe").is_err());
    }

    #[test]
    fn kill_and_suspend_a_child() {
        // Spawn a harmless long-running child and stop it.
        let mut cmd = if cfg!(windows) {
            let mut c = std::process::Command::new("ping");
            c.args(["-n", "30", "127.0.0.1"]);
            c
        } else {
            let mut c = std::process::Command::new("sleep");
            c.arg("30");
            c
        };
        cmd.stdout(std::process::Stdio::null());
        let mut child = cmd.spawn().expect("spawn child");
        let pid = child.id();
        assert!(act(ResponseMode::Suspend, pid).is_ok());
        assert!(act(ResponseMode::Kill, pid).is_ok());
        let status = child.wait().unwrap();
        assert!(!status.success());
    }
}
