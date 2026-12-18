// Hisn - ransomware early warning and response
// Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
// Licensed under the MIT License. See LICENSE in the project root.

//! Hisn: ransomware early warning and response.
//!
//! The binary is a thin wrapper around [`cli::run`]. The modules are public
//! so the detection engine can be embedded and tested directly.

pub mod attribution;
pub mod canary;
pub mod cli;
pub mod engine;
pub mod entropy;
pub mod event;
pub mod heuristics;
pub mod paths;
pub mod report;
pub mod respond;
pub mod simulate;
pub mod ui;
pub mod watch;
