// Hisn - ransomware early warning and response
// Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
// Licensed under the MIT License. See LICENSE in the project root.

//! Stateless checks used by the detection engine: file extensions, ransom
//! note names, magic bytes and suspicious command lines.

use std::path::Path;

/// Extensions appended or substituted by well known ransomware families.
pub const KNOWN_RANSOM_EXTENSIONS: &[&str] = &[
    "locked",
    "encrypted",
    "enc",
    "crypt",
    "crypted",
    "cry",
    "crypto",
    "crinf",
    "locky",
    "zepto",
    "odin",
    "thor",
    "aesir",
    "osiris",
    "cerber",
    "cerber3",
    "wncry",
    "wnry",
    "wcry",
    "wannacry",
    "ryk",
    "ryuk",
    "conti",
    "lockbit",
    "lockbit3",
    "basta",
    "akira",
    "royal",
    "blackcat",
    "hive",
    "phobos",
    "eking",
    "elbie",
    "devos",
    "djvu",
    "makop",
    "dharma",
    "zzzzz",
    "vvv",
    "ccc",
    "ttt",
    "ecc",
    "exx",
    "ezz",
    "encrypt",
    "pay2key",
    "payday",
    "ransom",
    "ransomware",
    "kraken",
    "medusa",
    "babuk",
    "babyk",
    "clop",
    "cl0p",
    "maze",
    "nefilim",
    "revil",
    "sodinokibi",
    "petya",
    "gandcrab",
    "krab",
];

/// Ordinary extensions that are never "random looking", even when they are
/// five to eight characters long.
const COMMON_EXTENSIONS: &[&str] = &[
    "backup",
    "bak",
    "tmp",
    "temp",
    "part",
    "partial",
    "crdownload",
    "download",
    "docx",
    "xlsx",
    "pptx",
    "docm",
    "xlsm",
    "pptm",
    "dotx",
    "jpeg",
    "tiff",
    "webp",
    "heic",
    "html",
    "json",
    "yaml",
    "toml",
    "class",
    "swift",
    "scala",
    "kotlin",
    "psd1",
    "psm1",
    "accdb",
    "sqlite",
    "flac",
    "opus",
    "webm",
    "mpeg",
    "epub",
    "mobi",
    "pages",
    "numbers",
    "chm",
    "lnk",
    "cache",
    "config",
    "lock",
    "orig",
    "patch",
    "diff",
    "plist",
    "xhtml",
    "ipynb",
    "parquet",
    "vsdx",
    "msg",
    "vcard",
    "ics",
    "xps",
    "oxps",
    "zipx",
    "tar",
    "tgz",
    "gzip",
    "bzip2",
    "blend",
    "sketch",
    "dwg",
    "indd",
    "aspx",
    "jsonl",
    "markdown",
];

/// Types whose normal content is already compressed or encrypted-looking.
/// A high entropy reading on these is expected and not a signal by itself.
pub const COMPRESSED_TYPES: &[&str] = &[
    "zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "odt", "ods", "odp", "epub", "jar",
    "apk", "jpg", "jpeg", "png", "gif", "webp", "heic", "avif", "mp3", "aac", "ogg", "opus",
    "flac", "mp4", "m4a", "m4v", "mkv", "avi", "mov", "webm", "7z", "rar", "gz", "tgz", "bz2",
    "xz", "zst", "cab", "msi", "pdf", "kdbx", "gpg", "pgp", "age",
];

/// Types whose normal content has clearly low entropy (text, source, raw).
pub const LOW_ENTROPY_TYPES: &[&str] = &[
    "txt", "csv", "tsv", "log", "md", "json", "xml", "html", "htm", "rtf", "sql", "ini", "cfg",
    "conf", "yaml", "yml", "toml", "ps1", "bat", "cmd", "sh", "py", "js", "ts", "c", "cc", "cpp",
    "h", "hpp", "rs", "java", "cs", "go", "rb", "php", "bmp", "wav", "doc", "xls", "ppt", "svg",
    "tex", "eml", "vcf", "ics",
];

/// Returns the lowercase extension of a path, if any.
pub fn ext_of(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
}

/// For `report.docx.locked` returns `docx`, the extension before the last one.
pub fn inner_ext_of(path: &Path) -> Option<String> {
    let stem = path.file_stem()?;
    ext_of(Path::new(stem))
}

pub fn is_known_ransom_ext(ext: &str) -> bool {
    let e = ext.to_ascii_lowercase();
    KNOWN_RANSOM_EXTENSIONS.contains(&e.as_str())
}

pub fn is_compressed_type(ext: &str) -> bool {
    COMPRESSED_TYPES.contains(&ext)
}

pub fn is_low_entropy_type(ext: &str) -> bool {
    LOW_ENTROPY_TYPES.contains(&ext)
}

/// A five to eight character alphanumeric extension that is not a common
/// file type and either mixes digits and letters or has almost no vowels,
/// for example `.x7k2q` or `.qwrtzp`. Many families use such per-victim IDs.
pub fn looks_random_ext(ext: &str) -> bool {
    let e = ext.to_ascii_lowercase();
    if !(5..=8).contains(&e.len()) || !e.chars().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    if COMMON_EXTENSIONS.contains(&e.as_str()) || is_compressed_type(&e) || is_low_entropy_type(&e)
    {
        return false;
    }
    let digits = e.chars().filter(|c| c.is_ascii_digit()).count();
    let letters = e.len() - digits;
    let vowels = e.chars().filter(|c| "aeiouy".contains(*c)).count();
    (digits > 0 && letters > 0) || (letters == e.len() && vowels <= 1)
}

/// How an extension change between two paths should be classified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtChange {
    None,
    KnownRansom(String),
    Suspicious(String),
    Benign,
}

/// Classify a rename from `from` to `to` by its extension change.
pub fn classify_ext_change(from: &Path, to: &Path) -> ExtChange {
    let old = ext_of(from).unwrap_or_default();
    let new = match ext_of(to) {
        Some(e) => e,
        None => return ExtChange::None,
    };
    if old == new {
        return ExtChange::None;
    }
    if is_known_ransom_ext(&new) {
        return ExtChange::KnownRansom(new);
    }
    if looks_random_ext(&new) {
        return ExtChange::Suspicious(new);
    }
    ExtChange::Benign
}

/// File name patterns used for ransom notes. Matching is case-insensitive on
/// the file name only.
pub fn is_ransom_note(path: &Path) -> bool {
    let name = match path.file_name().and_then(|n| n.to_str()) {
        Some(n) => n.to_ascii_lowercase(),
        None => return false,
    };
    let note_ext = [
        ".txt", ".html", ".htm", ".hta", ".url", ".rtf", ".png", ".bmp",
    ]
    .iter()
    .any(|e| name.ends_with(e));
    if !note_ext {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "readme_decrypt",
        "readme-decrypt",
        "decrypt_instruction",
        "decrypt-instruction",
        "decrypt_files",
        "decrypt-files",
        "how_to_recover",
        "how-to-recover",
        "how_to_decrypt",
        "how-to-decrypt",
        "how_to_restore",
        "how-to-restore",
        "how to decrypt",
        "how to recover",
        "how to restore",
        "!!!_read_me",
        "!!!_readme",
        "!!!readme",
        "!!! read me",
        "_readme",
        "restore_files",
        "restore-my-files",
        "recover_files",
        "recovery_instructions",
        "your_files_are_encrypted",
        "files_encrypted",
        "ransom_note",
        "_help_instructions",
        "help_decrypt",
        "help_your_files",
        "@please_read_me@",
        "@readme",
        "read_me_to_decrypt",
        "unlock_files",
        "how_to_back_files",
        "readme.hta",
    ];
    PREFIXES.iter().any(|p| name.starts_with(p))
        || (name.contains("decrypt") && (name.contains("readme") || name.contains("read_me")))
        || (name.contains("restore") && name.contains("files") && name.contains("readme"))
}

/// What a file of a given type is expected to start with.
fn expected_magic(ext: &str) -> Option<&'static [&'static [u8]]> {
    const ZIP: &[&[u8]] = &[b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"];
    const PDF: &[&[u8]] = &[b"%PDF"];
    const PNG: &[&[u8]] = &[b"\x89PNG\r\n\x1a\n"];
    const JPG: &[&[u8]] = &[b"\xFF\xD8\xFF"];
    const GIF: &[&[u8]] = &[b"GIF87a", b"GIF89a"];
    const OLE: &[&[u8]] = &[b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"];
    const SEVENZ: &[&[u8]] = &[b"7z\xBC\xAF\x27\x1C"];
    const RAR: &[&[u8]] = &[b"Rar!\x1A\x07"];
    const GZ: &[&[u8]] = &[b"\x1F\x8B"];
    const BMP: &[&[u8]] = &[b"BM"];
    const RTF: &[&[u8]] = &[b"{\\rtf"];
    match ext {
        "zip" | "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm" | "odt" | "ods" | "odp"
        | "epub" | "jar" | "apk" => Some(ZIP),
        "pdf" => Some(PDF),
        "png" => Some(PNG),
        "jpg" | "jpeg" => Some(JPG),
        "gif" => Some(GIF),
        "doc" | "xls" | "ppt" | "msg" => Some(OLE),
        "7z" => Some(SEVENZ),
        "rar" => Some(RAR),
        "gz" | "tgz" => Some(GZ),
        "bmp" => Some(BMP),
        "rtf" => Some(RTF),
        _ => None,
    }
}

/// Result of comparing a file's header with its extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MagicCheck {
    /// The type has no known signature, or the header is too short or blank.
    Unknown,
    Match,
    Mismatch,
}

/// Check that `header` looks like the type named by `ext`. Headers that are
/// all zero bytes are treated as "still being written" and not judged.
pub fn check_magic(ext: &str, header: &[u8]) -> MagicCheck {
    let Some(sigs) = expected_magic(ext) else {
        return MagicCheck::Unknown;
    };
    if header.len() < 4 || header.iter().all(|&b| b == 0) {
        return MagicCheck::Unknown;
    }
    if sigs.iter().any(|s| header.starts_with(s)) {
        MagicCheck::Match
    } else {
        MagicCheck::Mismatch
    }
}

/// A command line pattern that ransomware commonly runs to destroy backups
/// or disable recovery before or while encrypting.
#[derive(Debug, Clone, Copy)]
pub struct CommandRule {
    pub id: &'static str,
    pub description: &'static str,
    /// Every token must appear (case-insensitive) in the command line.
    pub all_of: &'static [&'static str],
}

pub const COMMAND_RULES: &[CommandRule] = &[
    CommandRule {
        id: "vssadmin_delete_shadows",
        description: "Volume shadow copies deleted with vssadmin",
        all_of: &["vssadmin", "delete", "shadows"],
    },
    CommandRule {
        id: "vssadmin_resize_shadowstorage",
        description: "Shadow storage shrunk with vssadmin (wipes shadow copies)",
        all_of: &["vssadmin", "resize", "shadowstorage"],
    },
    CommandRule {
        id: "wmic_shadowcopy_delete",
        description: "Volume shadow copies deleted with wmic",
        all_of: &["wmic", "shadowcopy", "delete"],
    },
    CommandRule {
        id: "powershell_shadowcopy_delete",
        description: "Volume shadow copies deleted through PowerShell/CIM",
        all_of: &["win32_shadowcopy", "delete"],
    },
    CommandRule {
        id: "bcdedit_recovery_disabled",
        description: "Windows recovery disabled with bcdedit",
        all_of: &["bcdedit", "recoveryenabled", "no"],
    },
    CommandRule {
        id: "bcdedit_ignore_failures",
        description: "Boot failure recovery disabled with bcdedit",
        all_of: &["bcdedit", "bootstatuspolicy", "ignoreallfailures"],
    },
    CommandRule {
        id: "wbadmin_delete_catalog",
        description: "Backup catalog deleted with wbadmin",
        all_of: &["wbadmin", "delete", "catalog"],
    },
    CommandRule {
        id: "wbadmin_delete_backup",
        description: "System state backups deleted with wbadmin",
        all_of: &["wbadmin", "delete", "systemstatebackup"],
    },
];

/// Returns the first rule matched by a command line.
pub fn match_command(cmdline: &str) -> Option<&'static CommandRule> {
    let lower = cmdline.to_ascii_lowercase();
    COMMAND_RULES
        .iter()
        .find(|r| r.all_of.iter().all(|t| lower.contains(t)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn extensions() {
        assert_eq!(ext_of(Path::new("a/B.DOCX")).as_deref(), Some("docx"));
        assert_eq!(
            inner_ext_of(Path::new("report.docx.locked")).as_deref(),
            Some("docx")
        );
        assert!(is_known_ransom_ext("LOCKED"));
        assert!(is_known_ransom_ext("lockbit"));
        assert!(!is_known_ransom_ext("docx"));
    }

    #[test]
    fn random_extension_detection() {
        assert!(looks_random_ext("x7k2q"));
        assert!(looks_random_ext("qwrtzp"));
        assert!(looks_random_ext("a1b2c3d4"));
        assert!(!looks_random_ext("backup"));
        assert!(!looks_random_ext("docx"));
        assert!(!looks_random_ext("markdown"));
        assert!(!looks_random_ext("abc"));
        assert!(!looks_random_ext("toolongext9"));
        assert!(!looks_random_ext("image"));
    }

    #[test]
    fn ext_change_classification() {
        let p = |s: &str| PathBuf::from(s);
        assert_eq!(
            classify_ext_change(&p("a.docx"), &p("a.docx.locked")),
            ExtChange::KnownRansom("locked".into())
        );
        assert_eq!(
            classify_ext_change(&p("a.pdf"), &p("a.pdf.x7k2q")),
            ExtChange::Suspicious("x7k2q".into())
        );
        assert_eq!(
            classify_ext_change(&p("a.txt"), &p("a.md")),
            ExtChange::Benign
        );
        assert_eq!(
            classify_ext_change(&p("a.txt"), &p("b.txt")),
            ExtChange::None
        );
    }

    #[test]
    fn ransom_note_names() {
        for n in [
            "README_DECRYPT.txt",
            "readme_decrypt_files.html",
            "HOW_TO_RECOVER_FILES.txt",
            "How To Decrypt.txt",
            "!!!_READ_ME_!!!.txt",
            "_readme.txt",
            "RESTORE-MY-FILES.TXT",
            "@Please_Read_Me@.txt",
        ] {
            assert!(is_ransom_note(Path::new(n)), "{n} should match");
        }
        for n in [
            "README.md",
            "readme.txt",
            "budget.xlsx",
            "decrypt_tool_notes.docx",
            "how_to_cook.txt",
        ] {
            assert!(!is_ransom_note(Path::new(n)), "{n} should not match");
        }
    }

    #[test]
    fn magic_bytes() {
        assert_eq!(check_magic("docx", b"PK\x03\x04rest"), MagicCheck::Match);
        assert_eq!(check_magic("pdf", b"%PDF-1.7\n"), MagicCheck::Match);
        assert_eq!(
            check_magic("png", b"\x89PNG\r\n\x1a\n...."),
            MagicCheck::Match
        );
        assert_eq!(
            check_magic("docx", b"\x13\x9a\xfe\x01\x77"),
            MagicCheck::Mismatch
        );
        assert_eq!(check_magic("pdf", b"\x00\x00\x00\x00"), MagicCheck::Unknown);
        assert_eq!(check_magic("txt", b"anything"), MagicCheck::Unknown);
        assert_eq!(check_magic("jpg", b"\xFF"), MagicCheck::Unknown);
    }

    #[test]
    fn command_rules() {
        let hit = |c: &str| match_command(c).map(|r| r.id);
        assert_eq!(
            hit("C:\\Windows\\system32\\vssadmin.exe Delete Shadows /All /Quiet"),
            Some("vssadmin_delete_shadows")
        );
        assert_eq!(
            hit("wmic shadowcopy delete /nointeractive"),
            Some("wmic_shadowcopy_delete")
        );
        assert_eq!(
            hit("bcdedit /set {default} recoveryenabled No"),
            Some("bcdedit_recovery_disabled")
        );
        assert_eq!(
            hit("wbadmin DELETE CATALOG -quiet"),
            Some("wbadmin_delete_catalog")
        );
        assert_eq!(hit("vssadmin list shadows"), None);
        assert_eq!(hit("notepad.exe report.txt"), None);
    }
}
