// Hisn - ransomware early warning and response
// Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
// Licensed under the MIT License. See LICENSE in the project root.

//! Canary (decoy) files.
//!
//! Canaries are realistic looking files that no person or program has a
//! reason to change. Their names sort to the very start (or the very end) of
//! a folder listing, which is the order most ransomware walks a directory, so
//! they tend to be hit before real documents. Every canary Hisn plants is
//! recorded in a manifest together with its SHA-256, so removal deletes
//! exactly those files and nothing else.

use crate::paths;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// A decoy: its file name and a function that produces its bytes.
struct Template {
    name: &'static str,
    build: fn() -> Vec<u8>,
}

const TEMPLATES: &[Template] = &[
    Template {
        name: "000_passwords.docx",
        build: fake_docx,
    },
    Template {
        name: "00_bank_statement_2026.pdf",
        build: fake_pdf,
    },
    Template {
        name: "~$budget_2026.xlsx",
        build: fake_xlsx,
    },
    Template {
        name: "zzz_recovery_keys.txt",
        build: fake_txt,
    },
];

/// File names used for canaries, in planting order.
pub fn template_names() -> Vec<&'static str> {
    TEMPLATES.iter().map(|t| t.name).collect()
}

fn filler(title: &str, lines: usize) -> String {
    let mut s = String::new();
    s.push_str(title);
    s.push('\n');
    for i in 0..lines {
        s.push_str(&format!(
            "Line {:03}  Account review, reference RF-{:05}, owner finance team, status pending.\n",
            i + 1,
            10_000 + i * 37
        ));
    }
    s
}

fn fake_docx() -> Vec<u8> {
    let mut v = b"PK\x03\x04\x14\x00\x06\x00\x08\x00".to_vec();
    v.extend_from_slice(b"[Content_Types].xml word/document.xml\n");
    v.extend_from_slice(filler("Shared passwords - do not distribute", 120).as_bytes());
    v
}

fn fake_xlsx() -> Vec<u8> {
    let mut v = b"PK\x03\x04\x14\x00\x06\x00\x08\x00".to_vec();
    v.extend_from_slice(b"[Content_Types].xml xl/workbook.xml\n");
    v.extend_from_slice(filler("Budget 2026 - draft", 120).as_bytes());
    v
}

fn fake_pdf() -> Vec<u8> {
    let mut v = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n1 0 obj\n<< /Type /Catalog >>\nendobj\n".to_vec();
    v.extend_from_slice(filler("Bank statement 2026", 120).as_bytes());
    v.extend_from_slice(b"%%EOF\n");
    v
}

fn fake_txt() -> Vec<u8> {
    filler("Recovery keys for laptop and backup drive", 80).into_bytes()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanaryEntry {
    pub path: PathBuf,
    pub sha256: String,
    pub planted_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    pub canaries: Vec<CanaryEntry>,
}

impl Manifest {
    /// Load a manifest, or an empty one if the file does not exist yet.
    pub fn load(path: &Path) -> std::io::Result<Manifest> {
        match std::fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Manifest {
                version: 1,
                canaries: Vec::new(),
            }),
            Err(e) => Err(e),
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let text = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        std::fs::write(path, text)
    }

    /// Comparison keys of every canary path.
    pub fn keys(&self) -> HashSet<String> {
        self.canaries.iter().map(|c| paths::key(&c.path)).collect()
    }

    pub fn find(&self, path: &Path) -> Option<&CanaryEntry> {
        let k = paths::key(path);
        self.canaries.iter().find(|c| paths::key(&c.path) == k)
    }
}

/// State of a planted canary on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryState {
    Intact,
    Modified,
    Missing,
}

impl CanaryState {
    pub fn label(self) -> &'static str {
        match self {
            CanaryState::Intact => "intact",
            CanaryState::Modified => "MODIFIED",
            CanaryState::Missing => "MISSING",
        }
    }
}

pub fn state_of(entry: &CanaryEntry) -> CanaryState {
    match std::fs::read(&entry.path) {
        Ok(bytes) if sha256_hex(&bytes) == entry.sha256 => CanaryState::Intact,
        Ok(_) => CanaryState::Modified,
        Err(_) => CanaryState::Missing,
    }
}

#[derive(Debug, Default)]
pub struct PlantReport {
    pub planted: Vec<PathBuf>,
    pub skipped_existing: Vec<PathBuf>,
}

/// Plant canaries in every directory and record them in the manifest at
/// `manifest_path`. Existing files are never overwritten.
pub fn plant(dirs: &[PathBuf], manifest_path: &Path) -> std::io::Result<PlantReport> {
    let mut manifest = Manifest::load(manifest_path)?;
    manifest.version = 1;
    let mut report = PlantReport::default();
    let now = chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false);
    for dir in dirs {
        let dir = paths::absolute(dir);
        if !dir.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("not a directory: {}", dir.display()),
            ));
        }
        for t in TEMPLATES {
            let path = dir.join(t.name);
            if path.exists() {
                report.skipped_existing.push(path);
                continue;
            }
            let bytes = (t.build)();
            // create_new guarantees we never clobber a file that appeared
            // between the exists() check and the write.
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            f.write_all(&bytes)?;
            manifest
                .canaries
                .retain(|c| paths::key(&c.path) != paths::key(&path));
            manifest.canaries.push(CanaryEntry {
                path: path.clone(),
                sha256: sha256_hex(&bytes),
                planted_at: now.clone(),
            });
            report.planted.push(path);
        }
    }
    manifest.save(manifest_path)?;
    Ok(report)
}

#[derive(Debug, Default)]
pub struct RemoveReport {
    pub removed: Vec<PathBuf>,
    pub already_gone: Vec<PathBuf>,
    /// Modified canaries that were kept because `force` was not set.
    pub kept_modified: Vec<PathBuf>,
}

/// Delete the canaries listed in the manifest. Only paths recorded in the
/// manifest are touched. A canary whose content changed is kept unless
/// `force` is set, since a changed file might no longer be ours alone.
pub fn remove(manifest_path: &Path, force: bool) -> std::io::Result<RemoveReport> {
    let mut manifest = Manifest::load(manifest_path)?;
    let mut report = RemoveReport::default();
    let mut keep = Vec::new();
    for entry in manifest.canaries.drain(..) {
        match state_of(&entry) {
            CanaryState::Intact => {
                std::fs::remove_file(&entry.path)?;
                report.removed.push(entry.path);
            }
            CanaryState::Missing => report.already_gone.push(entry.path),
            CanaryState::Modified if force => {
                std::fs::remove_file(&entry.path)?;
                report.removed.push(entry.path);
            }
            CanaryState::Modified => {
                report.kept_modified.push(entry.path.clone());
                keep.push(entry);
            }
        }
    }
    manifest.canaries = keep;
    manifest.save(manifest_path)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_have_valid_magic() {
        use crate::heuristics::{check_magic, ext_of, MagicCheck};
        for t in TEMPLATES {
            let bytes = (t.build)();
            let ext = ext_of(Path::new(t.name)).unwrap();
            let m = check_magic(&ext, &bytes[..16]);
            assert!(m != MagicCheck::Mismatch, "{} has bad magic", t.name);
            assert!(crate::entropy::shannon(&bytes) < 6.0);
        }
    }

    #[test]
    fn plant_list_remove_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("state").join("canaries.json");
        let work = dir.path().join("docs");
        std::fs::create_dir(&work).unwrap();
        // A real user file with the same name as a template must survive.
        std::fs::write(work.join("zzz_recovery_keys.txt"), b"mine").unwrap();
        std::fs::write(work.join("thesis.docx"), b"real work").unwrap();

        let r = plant(std::slice::from_ref(&work), &manifest).unwrap();
        assert_eq!(r.planted.len(), TEMPLATES.len() - 1);
        assert_eq!(r.skipped_existing.len(), 1);

        let m = Manifest::load(&manifest).unwrap();
        assert_eq!(m.canaries.len(), TEMPLATES.len() - 1);
        assert!(m.find(&work.join("000_passwords.docx")).is_some());
        assert!(m.find(&work.join("zzz_recovery_keys.txt")).is_none());
        assert!(m
            .canaries
            .iter()
            .all(|c| state_of(c) == CanaryState::Intact));

        // Tamper with one canary: it is kept unless forced.
        std::fs::write(work.join("000_passwords.docx"), b"encrypted!").unwrap();
        let r = remove(&manifest, false).unwrap();
        assert_eq!(r.removed.len(), TEMPLATES.len() - 2);
        assert_eq!(r.kept_modified.len(), 1);
        let r = remove(&manifest, true).unwrap();
        assert_eq!(r.removed.len(), 1);

        // Only canaries were deleted.
        assert_eq!(
            std::fs::read(work.join("zzz_recovery_keys.txt")).unwrap(),
            b"mine"
        );
        assert!(work.join("thesis.docx").exists());
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 2);
        assert!(Manifest::load(&manifest).unwrap().canaries.is_empty());
    }

    #[test]
    fn plant_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("c.json");
        plant(&[dir.path().to_path_buf()], &manifest).unwrap();
        let again = plant(&[dir.path().to_path_buf()], &manifest).unwrap();
        assert!(again.planted.is_empty());
        assert_eq!(again.skipped_existing.len(), TEMPLATES.len());
        assert_eq!(
            Manifest::load(&manifest).unwrap().canaries.len(),
            TEMPLATES.len()
        );
    }
}
