// Hisn - ransomware early warning and response
// Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
// Licensed under the MIT License. See LICENSE in the project root.

//! Shannon entropy of file content.
//!
//! Encrypted data is statistically close to random, so its byte entropy sits
//! near the maximum of 8 bits per byte. Plain text, office XML, source code and
//! uncompressed images sit far below that. Hisn samples the head and the tail
//! of a file (where most ransomware families start, and where partial
//! encryptors often stop) instead of reading the whole file.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Bytes read from the start of the file.
pub const HEAD_SAMPLE: usize = 32 * 1024;
/// Bytes read from the end of the file, when the file is large enough.
pub const TAIL_SAMPLE: usize = 32 * 1024;
/// Entropy at or above this value is treated as "looks encrypted or compressed".
pub const HIGH_ENTROPY: f64 = 7.5;
/// Samples smaller than this are too short for a meaningful entropy estimate.
pub const MIN_SAMPLE: usize = 1024;

/// Shannon entropy in bits per byte, from 0.0 (constant) to 8.0 (uniform).
pub fn shannon(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// A sampled view of a file: its entropy, the first bytes (for magic checks)
/// and how many bytes were looked at.
#[derive(Debug, Clone)]
pub struct Sample {
    pub entropy: f64,
    pub header: Vec<u8>,
    pub sampled: usize,
    pub file_len: u64,
}

impl Sample {
    /// True when the sample is large enough to judge entropy.
    pub fn is_meaningful(&self) -> bool {
        self.sampled >= MIN_SAMPLE
    }
}

/// Read the head (and tail, for large files) of `path` and measure entropy.
pub fn sample_file(path: &Path) -> std::io::Result<Sample> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let mut buf = Vec::with_capacity(HEAD_SAMPLE + TAIL_SAMPLE);

    let head_len = (len as usize).min(HEAD_SAMPLE);
    let mut head = vec![0u8; head_len];
    let n = read_fully(&mut f, &mut head)?;
    head.truncate(n);
    buf.extend_from_slice(&head);

    if len as usize > HEAD_SAMPLE + TAIL_SAMPLE {
        f.seek(SeekFrom::End(-(TAIL_SAMPLE as i64)))?;
        let mut tail = vec![0u8; TAIL_SAMPLE];
        let n = read_fully(&mut f, &mut tail)?;
        tail.truncate(n);
        buf.extend_from_slice(&tail);
    } else if len as usize > HEAD_SAMPLE {
        let mut rest = Vec::new();
        f.read_to_end(&mut rest)?;
        buf.extend_from_slice(&rest);
    }

    let header = head.iter().take(16).copied().collect();
    Ok(Sample {
        entropy: shannon(&buf),
        header,
        sampled: buf.len(),
        file_len: len,
    })
}

fn read_fully(f: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match f.read(&mut buf[total..])? {
            0 => break,
            n => total += n,
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_constant_are_zero() {
        assert_eq!(shannon(&[]), 0.0);
        assert_eq!(shannon(&[7u8; 4096]), 0.0);
    }

    #[test]
    fn two_symbols_is_one_bit() {
        let data: Vec<u8> = (0..4096).map(|i| (i % 2) as u8).collect();
        assert!((shannon(&data) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn all_bytes_uniform_is_eight_bits() {
        let data: Vec<u8> = (0..256 * 64).map(|i| (i % 256) as u8).collect();
        assert!((shannon(&data) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn english_text_is_low() {
        let text = "The quarterly budget review is scheduled for Monday. ".repeat(200);
        let e = shannon(text.as_bytes());
        assert!(e > 3.0 && e < 5.0, "entropy was {e}");
    }

    #[test]
    fn pseudo_random_is_high() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let data: Vec<u8> = (0..32 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect();
        assert!(shannon(&data) > HIGH_ENTROPY);
    }

    #[test]
    fn sample_file_reads_head_and_tail() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("big.bin");
        let mut data = vec![b'a'; 200 * 1024];
        data[0] = b'%';
        std::fs::write(&p, &data).unwrap();
        let s = sample_file(&p).unwrap();
        assert_eq!(s.sampled, HEAD_SAMPLE + TAIL_SAMPLE);
        assert_eq!(s.file_len, 200 * 1024);
        assert_eq!(s.header[0], b'%');
        assert!(s.entropy < 0.1);
    }
}
