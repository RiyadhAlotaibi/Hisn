// Hisn - ransomware early warning and response
// Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
// Licensed under the MIT License. See LICENSE in the project root.

//! A safe ransomware simulator for demos and tests.
//!
//! The simulator only ever touches files it generated itself. It records
//! every file it creates in a marker file inside the target folder, and it
//! refuses to run if the folder holds anything else (other than unmodified
//! Hisn canaries listed in a canary manifest passed in explicitly). Its
//! "encryption" is a XOR with a seeded pseudo-random keystream: enough to
//! look like ciphertext to every heuristic, trivially reversible, and not
//! cryptography in any sense.

use crate::canary::{self, CanaryState, Manifest};
use crate::paths;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const MARKER: &str = ".hisn-simulator.json";
pub const NOTE_NAME: &str = "README_DECRYPT_FILES.txt";
pub const LOCKED_EXT: &str = "locked";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Marker {
    pub created_by: String,
    pub version: u32,
    pub seed: u64,
    /// Every file name the simulator created in this folder, including the
    /// renamed `.locked` versions and the ransom note.
    pub files: Vec<String>,
}

impl Marker {
    fn load(dir: &Path) -> Option<Marker> {
        let text = fs::read_to_string(dir.join(MARKER)).ok()?;
        serde_json::from_str(&text).ok()
    }

    fn save(&self, dir: &Path) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        fs::write(dir.join(MARKER), text)
    }

    fn owns(&self, name: &str) -> bool {
        self.files.iter().any(|f| f == name)
    }
}

#[derive(Debug)]
pub enum SafetyError {
    /// The folder has content the simulator did not create.
    ForeignContent {
        dir: PathBuf,
        offending: Vec<String>,
    },
    /// The path exists but is not a directory.
    NotADirectory(PathBuf),
    Io(std::io::Error),
}

impl std::fmt::Display for SafetyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SafetyError::ForeignContent { dir, offending } => {
                let list: Vec<_> = offending.iter().take(5).cloned().collect();
                write!(
                    f,
                    "refusing to run: {} contains files the simulator did not create ({}{}). Use an empty or new folder.",
                    dir.display(),
                    list.join(", "),
                    if offending.len() > 5 { ", ..." } else { "" }
                )
            }
            SafetyError::NotADirectory(p) => write!(f, "{} is not a directory", p.display()),
            SafetyError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SafetyError {}

impl From<std::io::Error> for SafetyError {
    fn from(e: std::io::Error) -> Self {
        SafetyError::Io(e)
    }
}

/// Verify that `dir` is safe to simulate in. Returns the existing marker if
/// the folder was prepared before, or `None` for a new or empty folder.
///
/// Allowed content: the marker itself, files listed in the marker, and
/// unmodified canaries listed in `canaries`. Anything else, including any
/// subdirectory or symlink, is a refusal.
pub fn check_safe(dir: &Path, canaries: Option<&Manifest>) -> Result<Option<Marker>, SafetyError> {
    if !dir.exists() {
        return Ok(None);
    }
    if !dir.is_dir() {
        return Err(SafetyError::NotADirectory(dir.to_path_buf()));
    }
    let marker = Marker::load(dir);
    let mut offending = Vec::new();
    let mut seen_any = false;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        seen_any = true;
        let name = entry.file_name().to_string_lossy().to_string();
        let ft = entry.file_type()?;
        if name == MARKER && ft.is_file() {
            continue;
        }
        if !ft.is_file() {
            offending.push(name);
            continue;
        }
        let ours = marker.as_ref().is_some_and(|m| m.owns(&name));
        let canary = canaries
            .and_then(|m| m.find(&entry.path()))
            .is_some_and(|c| canary::state_of(c) == CanaryState::Intact);
        if !ours && !canary {
            offending.push(name);
        }
    }
    if !offending.is_empty() {
        offending.sort();
        return Err(SafetyError::ForeignContent {
            dir: dir.to_path_buf(),
            offending,
        });
    }
    if !seen_any {
        return Ok(None);
    }
    Ok(marker)
}

/// SplitMix64: a tiny, fast, seeded generator. Used for sample content and
/// the demo keystream. Not cryptographically secure, on purpose.
pub struct SplitMix64(u64);

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        SplitMix64(seed)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

/// XOR `data` with the keystream for `seed`. Applying it twice restores the
/// original bytes.
pub fn keystream_xor(data: &mut [u8], seed: u64) {
    let mut rng = SplitMix64::new(seed);
    let mut ks = vec![0u8; data.len()];
    rng.fill(&mut ks);
    for (d, k) in data.iter_mut().zip(ks) {
        *d ^= k;
    }
}

const KINDS: &[(&str, &str)] = &[
    ("report", "docx"),
    ("budget", "xlsx"),
    ("invoice", "pdf"),
    ("photo", "png"),
    ("notes", "txt"),
    ("customers", "csv"),
    ("scan", "jpg"),
    ("contract", "docx"),
];

const WORDS: &[&str] = &[
    "quarterly",
    "revenue",
    "customer",
    "invoice",
    "project",
    "meeting",
    "review",
    "budget",
    "contract",
    "delivery",
    "schedule",
    "approved",
    "pending",
    "Riyadh",
    "Jeddah",
    "Dammam",
    "supplier",
    "payment",
    "warehouse",
    "forecast",
    "summary",
    "draft",
    "final",
    "team",
];

fn sample_content(ext: &str, rng: &mut SplitMix64, size: usize) -> Vec<u8> {
    let mut v: Vec<u8> = match ext {
        "docx" | "xlsx" => b"PK\x03\x04\x14\x00\x06\x00\x08\x00".to_vec(),
        "pdf" => b"%PDF-1.7\n".to_vec(),
        "png" => b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".to_vec(),
        "jpg" => b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00".to_vec(),
        _ => Vec::new(),
    };
    while v.len() < size {
        if ext == "csv" {
            let line = format!(
                "{},{},{},{}\n",
                rng.next_u64() % 100_000,
                WORDS[(rng.next_u64() % WORDS.len() as u64) as usize],
                WORDS[(rng.next_u64() % WORDS.len() as u64) as usize],
                rng.next_u64() % 10_000
            );
            v.extend_from_slice(line.as_bytes());
        } else {
            let w = WORDS[(rng.next_u64() % WORDS.len() as u64) as usize];
            v.extend_from_slice(w.as_bytes());
            v.push(if rng.next_u64().is_multiple_of(12) {
                b'\n'
            } else {
                b' '
            });
        }
    }
    v.truncate(size);
    v
}

#[derive(Debug, Clone)]
pub struct SimOptions {
    pub files: usize,
    pub seed: u64,
    /// Time spent "encrypting" each file. The file stays open for this long,
    /// like a real encryptor working through a large document.
    pub pace: Duration,
    pub start_delay: Duration,
    pub quiet: bool,
}

impl Default for SimOptions {
    fn default() -> Self {
        SimOptions {
            files: 24,
            seed: 0x4849_534E,
            pace: Duration::from_millis(150),
            start_delay: Duration::from_millis(0),
            quiet: false,
        }
    }
}

/// Create `dir` (if needed) and fill it with generated sample files.
/// Fails with a safety error if the folder holds foreign content.
pub fn prepare(dir: &Path, opts: &SimOptions) -> Result<Marker, SafetyError> {
    if let Some(existing) = check_safe(dir, None)? {
        return Ok(existing);
    }
    fs::create_dir_all(dir)?;
    let mut marker = Marker {
        created_by: "hisn simulate".into(),
        version: 1,
        seed: opts.seed,
        files: Vec::new(),
    };
    // Write the marker before any sample so an interrupted run stays owned.
    marker.save(dir)?;
    let mut rng = SplitMix64::new(opts.seed);
    for i in 0..opts.files {
        let (stem, ext) = KINDS[i % KINDS.len()];
        let name = format!("{stem}_{:02}.{ext}", i + 1);
        let size = 24 * 1024 + (rng.next_u64() % (40 * 1024)) as usize;
        let content = sample_content(ext, &mut rng, size);
        marker.files.push(name.clone());
        marker.save(dir)?;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(&name))?;
        f.write_all(&content)?;
    }
    Ok(marker)
}

#[derive(Debug, Default, Clone)]
pub struct SimReport {
    pub encrypted: Vec<String>,
    pub note: Option<String>,
}

/// Run the simulated attack against `dir`. Prepares samples first if the
/// folder is new or empty. `canaries` lets the simulator also hit Hisn
/// canaries planted in that folder (they are Hisn's own decoys).
pub fn run(
    dir: &Path,
    opts: &SimOptions,
    canaries: Option<&Manifest>,
) -> Result<SimReport, SafetyError> {
    let dir = paths::absolute(dir);
    let mut marker = match check_safe(&dir, canaries)? {
        Some(m) => m,
        None => prepare(&dir, opts)?,
    };
    std::thread::sleep(opts.start_delay);

    // Targets: our own plain files plus intact canaries, in name order, the
    // way a naive encryptor walks a directory listing.
    let mut targets: Vec<String> = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name == MARKER || name == NOTE_NAME || name.ends_with(&format!(".{LOCKED_EXT}")) {
            continue;
        }
        targets.push(name);
    }
    targets.sort();

    let mut report = SimReport::default();
    for (i, name) in targets.iter().enumerate() {
        let path = dir.join(name);
        // Re-check ownership right before touching each file.
        let ours = marker.owns(name);
        let canary = canaries
            .and_then(|m| m.find(&path))
            .is_some_and(|c| canary::state_of(c) == CanaryState::Intact);
        if !ours && !canary {
            continue;
        }
        if !opts.quiet {
            println!("  [simulator] encrypting {name}");
        }
        encrypt_in_place(&path, opts.seed ^ (i as u64 + 1), opts.pace)?;
        let locked = format!("{name}.{LOCKED_EXT}");
        marker.files.push(locked.clone());
        marker.save(&dir)?;
        fs::rename(&path, dir.join(&locked))?;
        report.encrypted.push(locked);

        if i == 0 {
            marker.files.push(NOTE_NAME.to_string());
            marker.save(&dir)?;
            fs::write(dir.join(NOTE_NAME), RANSOM_NOTE)?;
            report.note = Some(NOTE_NAME.to_string());
            if !opts.quiet {
                println!("  [simulator] dropped {NOTE_NAME}");
            }
        }
    }
    Ok(report)
}

fn encrypt_in_place(path: &Path, seed: u64, pace: Duration) -> std::io::Result<()> {
    let mut f = OpenOptions::new().read(true).write(true).open(path)?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
    keystream_xor(&mut data, seed);
    f.seek(SeekFrom::Start(0))?;
    let chunks = 4usize;
    let step = data.len().div_ceil(chunks).max(1);
    for chunk in data.chunks(step) {
        f.write_all(chunk)?;
        f.flush()?;
        std::thread::sleep(pace / chunks as u32);
    }
    f.sync_all()?;
    Ok(())
}

const RANSOM_NOTE: &str = "THIS IS A HISN SIMULATION. NO REAL DATA WAS ENCRYPTED.\n\
\n\
The files in this folder were generated by `hisn simulate` and XORed with a\n\
fixed keystream. Real ransomware leaves a note like this one, which is one of\n\
the signals Hisn looks for.\n";

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> SimOptions {
        SimOptions {
            files: 6,
            pace: Duration::from_millis(1),
            quiet: true,
            ..Default::default()
        }
    }

    #[test]
    fn keystream_round_trip_and_entropy() {
        let original = b"hello world, hello world, hello world".repeat(200);
        let mut data = original.clone();
        keystream_xor(&mut data, 7);
        assert_ne!(data, original);
        assert!(crate::entropy::shannon(&data) > 7.5);
        keystream_xor(&mut data, 7);
        assert_eq!(data, original);
    }

    #[test]
    fn refuses_folder_with_foreign_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("my_thesis.docx"), b"precious").unwrap();
        let err = run(dir.path(), &fast(), None).unwrap_err();
        assert!(matches!(err, SafetyError::ForeignContent { .. }));
        assert_eq!(
            std::fs::read(dir.path().join("my_thesis.docx")).unwrap(),
            b"precious"
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn refuses_when_foreign_file_added_after_prepare() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("sim");
        prepare(&target, &fast()).unwrap();
        std::fs::write(target.join("real.txt"), b"real").unwrap();
        assert!(matches!(
            run(&target, &fast(), None),
            Err(SafetyError::ForeignContent { .. })
        ));
        assert_eq!(std::fs::read(target.join("real.txt")).unwrap(), b"real");
    }

    #[test]
    fn refuses_subdirectories_and_non_directories() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("nested")).unwrap();
        assert!(run(dir.path(), &fast(), None).is_err());
        let file = dir.path().join("nested").join("f.txt");
        std::fs::write(&file, b"x").unwrap();
        assert!(matches!(
            check_safe(&file, None),
            Err(SafetyError::NotADirectory(_))
        ));
    }

    #[test]
    fn simulates_in_new_folder() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("victim");
        let report = run(&target, &fast(), None).unwrap();
        assert_eq!(report.encrypted.len(), 6);
        assert!(target.join(NOTE_NAME).exists());
        for name in &report.encrypted {
            assert!(name.ends_with(".locked"));
            let s = crate::entropy::sample_file(&target.join(name)).unwrap();
            assert!(s.entropy > 7.5, "{name}: {}", s.entropy);
        }
        // Running again is allowed (folder is all ours) and encrypts nothing new.
        let again = run(&target, &fast(), None).unwrap();
        assert!(again.encrypted.is_empty());
    }

    #[test]
    fn canaries_are_accepted_only_when_listed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("victim");
        prepare(&target, &fast()).unwrap();
        let manifest_path = dir.path().join("canaries.json");
        canary::plant(std::slice::from_ref(&target), &manifest_path).unwrap();
        // Without the manifest the canaries look foreign.
        assert!(check_safe(&target, None).is_err());
        let m = Manifest::load(&manifest_path).unwrap();
        let report = run(&target, &fast(), Some(&m)).unwrap();
        assert_eq!(report.encrypted.len(), 6 + canary::template_names().len());
        assert!(report.encrypted[0].starts_with("000_passwords"));
    }
}
