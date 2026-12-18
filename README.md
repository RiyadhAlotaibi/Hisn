<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:040705,55:0F3B2C,100:C8F58A&height=210&section=header&text=Hisn&fontSize=66&fontColor=C8F58A&fontAlignY=36&desc=Ransomware%20early%20warning%20and%20response%2C%20written%20in%20Rust&descSize=16&descAlignY=58" width="100%" alt="Hisn" />

<p>
  <img src="https://img.shields.io/badge/rust-stable-C8F58A?color=C8F58A&labelColor=0C120E&style=flat-square&logo=rust&logoColor=C8F58A" alt="Rust stable" />
  <img src="https://img.shields.io/badge/platform-windows%20%7C%20linux-C8F58A?color=C8F58A&labelColor=0C120E&style=flat-square" alt="Platform" />
  <img src="https://img.shields.io/badge/tests-48%20passing-C8F58A?color=C8F58A&labelColor=0C120E&style=flat-square" alt="Tests" />
  <a href="https://github.com/RiyadhAlotaibi/Hisn/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/RiyadhAlotaibi/Hisn/ci.yml?branch=main&label=ci&color=C8F58A&labelColor=0C120E&style=flat-square" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-C8F58A?color=C8F58A&labelColor=0C120E&style=flat-square" alt="MIT License" /></a>
</p>

<b>Hisn</b> (Arabic <i>حصن</i>, "fortress") spots ransomware while it is working and can stop it.

</div>

Hisn watches your folders, plants decoy files that nothing should ever touch, and scores what it sees: content that suddenly turns random, headers that no longer match their file type, files renamed to `.locked`, ransom notes appearing, bursts of rewrites and commands that wipe your shadow copies. When the score crosses a critical threshold it tells you which process did it and, if you ask it to, suspends or kills that process. Every event goes to a JSONL log that turns into a standalone HTML incident report.

<p align="center">
  <img src="docs/demo.jpg" width="94%" alt="hisn demo stopping a simulated ransomware attack"/>
</p>

<p align="center">
  <img src="docs/report.jpg" width="94%" alt="Hisn HTML incident report"/>
</p>

## Contents

- [Why](#why)
- [How detection works](#how-detection-works)
- [Quick start](#quick-start)
- [See it work: `hisn demo`](#see-it-work-hisn-demo)
- [Usage](#usage)
- [Response modes and safety](#response-modes-and-safety)
- [Architecture](#architecture)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Author](#author)
- [License](#license)

## Why

Ransomware does its damage in minutes. Backups help afterwards, but every file encrypted before someone notices is a file that has to be restored, and many attacks delete local shadow copies first. Signature-based antivirus is blind to a new or repacked strain. Its behaviour is much harder to change: it has to read your files, overwrite them with ciphertext, rename them and leave a note.

Hisn watches for exactly that behaviour, in user mode, with no driver and no cloud service. It is small enough to read in an afternoon, and it is meant as an extra tripwire on a workstation, a lab tool for learning how behavioural detection works, and a base to build on.

## How detection works

Every file system change in the watched folders is normalised (created, modified, renamed, removed) and checked. Each check that fires produces a **signal** with a weight. Signals are summed over a sliding window (10 seconds by default), with a cap per signal type so one noisy check cannot carry the score alone.

| Signal | What triggers it | Weight | Cap per window | Signal severity |
|---|---|---:|---:|---|
| `canary` | A decoy planted by `hisn canary plant` is modified, renamed or deleted | 100 | 200 | critical |
| `suspicious_command` | A running process command line matches `vssadmin delete shadows`, `wmic shadowcopy delete`, `bcdedit ... recoveryenabled no`, `wbadmin delete catalog` and similar | 80 | 160 | critical |
| `ransom_note` | A file such as `README_DECRYPT*.txt`, `HOW_TO_RECOVER*`, `!!!_READ_ME*`, `_readme.txt` appears | 50 | 100 | high |
| `known_ransom_extension` | A file is renamed to a known ransomware extension (`.locked`, `.encrypted`, `.lockbit`, `.wncry`, `.ryk` and more than 50 others) | 35 | 105 | high |
| `magic_mismatch` | A `.docx/.xlsx/.pdf/.png/.jpg/.zip/...` file no longer starts with that type's magic bytes | 20 | 60 | medium |
| `entropy_spike` | Rewritten content is near 8 bits/byte and the file was clearly lower before (or is a text type) | 15 | 60 | medium |
| `suspicious_extension` | A file is renamed to a random-looking 5 to 8 character extension (`.x7k2q`) | 15 | 45 | medium |
| `burst` | 15 or more distinct files modified, renamed or deleted inside one window | 30 | 30 | medium |

**Thresholds:** score 30 is `MEDIUM`, 60 is `HIGH`, 100 is `CRITICAL`. A response (suspend or kill) only ever happens at critical. `--critical` moves all three thresholds proportionally.

**Entropy, without the usual false positives.** Hisn samples the first and last 32 KiB of a file and computes Shannon entropy. Encrypted data sits at about 7.99 bits/byte, but so do zip-based Office files, JPEGs and videos. So Hisn compares with what the file looked like before: a baseline is taken at start-up (up to `--baseline-limit` files) and from every creation it sees. A spike is only flagged when a file that was at or below 6.8 bits/byte jumps by at least 1.0 to 7.5 or more. When no baseline exists, only types that are normally low entropy (text, CSV, source code, old Office formats, BMP, WAV) are judged. Rewriting a `.zip` or `.mp4` with other compressed content is not a signal.

**Canaries.** Decoys are realistic, correctly typed files named to sort first or last in a folder listing (`000_passwords.docx`, `00_bank_statement_2026.pdf`, `~$budget_2026.xlsx`, `zzz_recovery_keys.txt`), because most encryptors walk folders in name order. Every canary is recorded with its SHA-256 in a manifest, so `hisn canary remove` deletes exactly those files and nothing else, and a canary whose content changed is kept unless you pass `--force`.

**Attribution (Windows).** Hisn asks the Windows Restart Manager (`RmStartSession`, `RmRegisterResources`, `RmGetList`) which processes hold the affected file open. Windows often reports a write only after the writer has closed the file, so after the first signal Hisn also sweeps that folder in the background for files that are open right now. When one of those files later turns out encrypted, the process that was seen holding it is attributed, even retroactively. A process is only blamed for files it was actually seen holding. The process poller attributes backup-destroying commands directly. PID, image path and command line are reported when visible. On other platforms file attribution is reported as unknown.

## Quick start

Requirements: a stable Rust toolchain. Windows 10/11 gets the full feature set, Linux runs everything except file attribution.

```sh
git clone https://github.com/RiyadhAlotaibi/Hisn.git
cd Hisn
cargo build --release

# See it detect and stop a (simulated) attack, no setup needed
./target/release/hisn demo

# Protect your own folders
./target/release/hisn canary plant                      # Documents, Desktop, Pictures
./target/release/hisn watch --log events.jsonl          # alert only (default)
./target/release/hisn watch --respond suspend --log events.jsonl

# Turn a log into an incident report
./target/release/hisn report events.jsonl --html report.html
```

## See it work: `hisn demo`

`hisn demo` creates a temporary folder, fills it with generated sample documents, plants canaries, starts a watcher, and then launches the safe simulator as a separate process to "encrypt" that folder. The response is limited to the simulator's PID, so the demo can never stop anything else. Real output from a release build on Windows 11 (paths shortened, full transcript in [`docs/demo-output.txt`](docs/demo-output.txt)):

```text
  HISN  ransomware early warning and response
  v0.1.0  demo

  files      24 generated samples, 4 canaries

  [simulator] encrypting 000_passwords.docx
  [simulator] dropped README_DECRYPT_FILES.txt
  [simulator] encrypting 00_bank_statement_2026.pdf
  23:24:36.727  CRITICAL  canary                  000_passwords.docx                  canary content modified  score 100
  23:24:36.736  [CRITICAL ALERT]  score 100 in 10s window, signals: canary, no process attributed yet
  23:24:36.736  HIGH      known_ransom_extension  000_passwords.docx.locked           renamed to .locked  score 135
  23:24:36.745  MEDIUM    entropy_spike           000_passwords.docx.locked           entropy 4.54 -> 7.98 bits/byte  score 150
  23:24:36.745  MEDIUM    magic_mismatch          000_passwords.docx.locked           header is not a valid .docx  score 170
  23:24:36.752  HIGH      ransom_note             README_DECRYPT_FILES.txt            ransom note file name  score 220
  ...
  23:24:37.359  [RESPONSE]  killed hisn.exe (pid 20136): terminated (done)

  DEMO SUMMARY
  encrypted  3 of 28 files before the attack ended
  detected   first signal +0.56s after the simulator was launched
  critical   +0.57s after launch, peak score 460
  response   kill hisn.exe (pid 20136), the simulator process
```

The simulator is the `hisn.exe` binary itself running `hisn simulate`, which is why the killed process has that name. Useful variations:

```sh
hisn demo --no-canary                  # behaviour heuristics only, no decoys
hisn demo --respond alert              # detect but do not stop
hisn demo --html report.html --keep    # write a report and keep the folder
```

A report generated from a demo run is in [`docs/sample-report.html`](docs/sample-report.html) (download it and open it in a browser). It contains a verdict, a score-over-time chart with the thresholds, a breakdown of signals, attributed processes, affected files and the full timeline.

**The simulator is safe by construction.** It only works in a folder that is new or empty, or that contains nothing but files it created itself (tracked in a `.hisn-simulator.json` marker) and, when a manifest is passed explicitly, unmodified Hisn canaries. Any other file, any subfolder or any symlink makes it refuse before touching anything. Its "encryption" is a XOR with a seeded SplitMix64 keystream: enough to look like ciphertext to every heuristic, reversible, and not cryptography.

## Usage

| Command | Description |
|---|---|
| `hisn watch [DIR]...` | Watch folders (default: Documents, Desktop, Pictures) and respond. Exit code 3 if critical was reached. |
| `hisn canary plant [DIR]...` | Plant decoys and record them in the manifest. Never overwrites an existing file. |
| `hisn canary list` | Show every planted canary and whether it is intact, modified or missing. |
| `hisn canary remove [--force]` | Delete the recorded canaries, and nothing else. |
| `hisn simulate --dir DIR` | Run the safe simulator (`--files`, `--pace-ms`, `--seed`, `--prepare-only`). |
| `hisn demo` | End-to-end demonstration in a temporary folder. |
| `hisn report LOG --html OUT` | Build a standalone HTML incident report from a JSONL log. |

| Flag (watch) | Default | Meaning |
|---|---|---|
| `--respond alert\|suspend\|kill` | `alert` | Action against attributed processes at critical score |
| `--log FILE` | none | Append every event as JSON lines (flushed per event) |
| `--window-secs N` | `10` | Length of the sliding scoring window |
| `--critical N` | `100` | Critical threshold (medium and high scale with it) |
| `--burst N` | `15` | Distinct changed files per window that count as a burst |
| `--manifest FILE` | `%LOCALAPPDATA%\Hisn\canaries.json` | Canary manifest (`~/.local/share/hisn/` on Linux) |
| `--baseline-limit N` | `2000` | Files sampled at start for entropy baselines (0 disables) |
| `--no-attribution` | off | Skip Restart Manager queries |
| `--no-proc-scan` | off | Skip the backup-destroying command poller |
| `--duration SECS` | forever | Stop after a fixed time |
| `-v, --verbose` | off | Also print informational events |
| `--color auto\|always\|never` | `auto` | Terminal colours (respects `NO_COLOR`) |

Each JSONL line has `ts`, `t_ms`, `kind` (`session_start`, `signal`, `alert`, `response`, `info`, `session_end`), `severity`, and where relevant `signal`, `path`, `weight`, `score`, `process` (`pid`, `name`, `exe`, `cmdline`), `action` and `ok`.

## Response modes and safety

| Mode | What happens at critical | Reversible |
|---|---|---|
| `alert` (default) | Alert and log only | Nothing to reverse |
| `suspend` | Every thread of the attributed process is suspended (Toolhelp snapshot + `SuspendThread`; `SIGSTOP` on Linux) | Yes, resume it with Process Explorer or `kill -CONT` |
| `kill` | The attributed process is terminated (`TerminateProcess`; `SIGKILL` on Linux) | No |

Safety rules that hold in every mode:

- A response only happens when the window score is at or above the critical threshold, and only against processes attributed by evidence (a held file handle or a matching command line). Each process is acted on at most once and every action is logged with its result.
- Hisn never acts on itself, its parent shell chain, PIDs 0 to 4, or a protected list of system processes (`System`, `smss`, `csrss`, `wininit`, `winlogon`, `services`, `lsass`, `svchost`, `explorer`, `dwm`, `MsMpEng`, `SearchIndexer` and others).
- Start with `alert` for a few days on your own machine and read the log before switching to `suspend`. Prefer `suspend` over `kill`: a suspended false positive costs nothing, a killed one may lose unsaved work.
- Run elevated if you want responses to work against processes running as another user or at higher integrity.

**False positives to expect.** Tools that legitimately rewrite many files can look like ransomware: disk encryption and file-level encryption tools, archivers updating archives in place, backup and sync clients (OneDrive, Dropbox) restoring or re-downloading folders, image editors batch-converting to compressed formats, and build systems in watched folders. Watch the folders where documents live, not build or cache directories, and keep the response at `alert` on machines that run such tools.

## Architecture

```text
                 +------------------------- hisn watch / demo -------------------------+
                 |                                                                      |
  folders  --->  |  notify (ReadDirectoryChangesW / inotify)                            |
                 |        |                                                             |
                 |        v                                                             |
                 |  watch::Monitor  -- normalises events, pairs renames --------+      |
                 |        |                                                      |      |
                 |        v                                                      |      |
                 |  engine::Engine                                               |      |
                 |    heuristics  (extensions, ransom notes, magic bytes)        |      |
                 |    entropy     (head + tail sample, baseline per file)        |      |
                 |    canary set  (from the manifest)                            |      |
                 |    sliding window score  ->  alert levels                     |      |
                 |        |                         ^          ^                 |      |
                 |        |                         |          |                 |      |
                 |        |        baseline thread -+          |                 |      |
                 |        |        process poller (sysinfo) ---+ suspicious cmds |      |
                 |        |        attribution sweeper (Restart Manager) <-------+      |
                 |        v                                                             |
                 |  respond  (guard: protected list, self, parents)  suspend | kill     |
                 |        |                                                             |
                 |        v                                                             |
                 |  sinks: ui (live terminal)   event (JSONL log)                       |
                 +------------------------------------|---------------------------------+
                                                      v
                                     hisn report  ->  standalone HTML
```

| Module | Responsibility |
|---|---|
| `entropy` | Shannon entropy and head/tail file sampling |
| `heuristics` | Ransomware extensions, random-extension test, ransom note names, magic bytes, command rules |
| `canary` | Decoy templates, plant, list and exact removal via a SHA-256 manifest |
| `engine` | Signals, weights and caps, sliding window, alert levels, responses |
| `watch` | notify wiring, rename pairing, baseline, process poller and attribution sweeper threads |
| `attribution` | Restart Manager queries, folder bisection, process details, command scanning |
| `respond` | Response modes, protected-process guard, suspend and kill per platform |
| `event` | Event records and sinks (JSONL, channel, memory) |
| `report` | HTML incident report with inline CSS and SVG |
| `simulate` | Safe simulator with ownership checks |
| `ui`, `cli`, `paths` | Terminal output, command line, default folders and path keys |

## Limitations

Hisn is honest about what a user-mode tool can do.

- **It reduces damage, it does not prevent it.** Detection needs a few files to change, so some files are usually lost before a response. Keep real, offline or immutable backups.
- **It is not a full EDR.** There is no kernel driver, no minifilter and no pre-write blocking. Malware running in the kernel, or with enough privilege to kill or blind Hisn, can bypass it.
- **Attribution is best effort.** It relies on catching a file handle while it is open, or a command line while the process runs. Very fast encryptors, injected code running inside a trusted process, and remote encryption over SMB from another machine can go unattributed. Without attribution Hisn still alerts, but has nothing to suspend or kill.
- **Command lines of elevated processes** are not visible to a non-elevated Hisn, so the backup-destroying command check works best when Hisn runs elevated.
- **Entropy cannot tell encryption from compression on its own.** Hisn uses baselines and file types to compensate, which is why a single high-entropy write is a weak signal and the score combines several.
- **Intermittent encryption** (only some blocks of large files) lowers the entropy signal. Header and extension checks still apply.
- **File attribution is Windows only** today. On Linux every other signal works and suspend/kill use `SIGSTOP`/`SIGKILL`. macOS should build but is untested.

## Roadmap

- Run as a Windows service with a tray notification
- ETW file I/O tracing (when elevated) for exact writer attribution
- Optional TOML configuration file and per-folder exclusions
- Automatic snapshot (VSS) of affected folders on the first high alert
- macOS FSEvents tuning and attribution via `lsof`-style queries
- Signed releases and a winget package

## Author

**Riyadh Alotaibi**, IT expert, AI specialist and database engineer based in Riyadh, Saudi Arabia.

GitHub: [github.com/RiyadhAlotaibi](https://github.com/RiyadhAlotaibi)

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Riyadh Alotaibi.
