// Hisn - ransomware early warning and response
// Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
// Licensed under the MIT License. See LICENSE in the project root.

//! Path helpers: default folders, data directory and comparison keys.

use std::path::{Path, PathBuf};

fn home() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
}

/// The folders watched when none are given: Documents, Desktop and Pictures
/// in the user's profile, when they exist.
pub fn default_watch_dirs() -> Vec<PathBuf> {
    let Some(h) = home() else {
        return Vec::new();
    };
    ["Documents", "Desktop", "Pictures"]
        .iter()
        .map(|d| h.join(d))
        .filter(|p| p.is_dir())
        .collect()
}

/// Where Hisn keeps its own state (the canary manifest).
pub fn data_dir() -> PathBuf {
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local).join("Hisn");
    }
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("hisn");
    }
    home()
        .map(|h| h.join(".local").join("share").join("hisn"))
        .unwrap_or_else(|| PathBuf::from(".hisn"))
}

pub fn default_manifest() -> PathBuf {
    data_dir().join("canaries.json")
}

/// Make a path absolute without resolving symlinks or adding `\\?\`.
pub fn absolute(p: &Path) -> PathBuf {
    std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf())
}

/// A normalised string used to compare paths from different sources
/// (notification events, manifests, user input).
pub fn key(p: &Path) -> String {
    let s = absolute(p).to_string_lossy().to_string();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s).to_string();
    if cfg!(windows) {
        s.replace('/', "\\").to_lowercase()
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_stable() {
        let a = key(Path::new("some/dir/file.txt"));
        let b = key(&absolute(Path::new("some/dir/file.txt")));
        assert_eq!(a, b);
    }

    #[cfg(windows)]
    #[test]
    fn keys_ignore_case_and_prefix_on_windows() {
        assert_eq!(
            key(Path::new(r"\\?\C:\Users\X\Doc.TXT")),
            key(Path::new(r"c:\users\x\doc.txt"))
        );
    }
}
