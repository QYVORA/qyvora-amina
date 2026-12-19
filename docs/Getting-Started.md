# Getting Started with AMINA

Operational security and local host exposure assessment. AMINA is a **one-shot CLI** — run one command in your terminal and it prints results and exits.

## 5-Step Quick Start

1. **Install `amina`** using the repository installer (`./install.sh` on Linux/macOS or `./install.ps1` on Windows), or build with Go (`go build ./cmd/amina` / `go build .`).
2. **Verify the binary** by running `amina version`.
3. **Check available commands** with `amina --help`.
4. **Run your first command (safe example):**
   ```sh
   amina recon assess --simulate
   ```
5. **Save machine-readable output** for reports or QYVORA AI using `-o json` (or `--format json`) and `--events stderr`.

## Real `--help` Output (excerpt)

```text
_
  ____ _____ ___  (_)___  ____ _
 / __ `/ __ `__ \/ / __ \/ __ `/
/ /_/ / / / / / / / / / / /_/ /
\__,_/_/ /_/ /_/_/_/ /_/\__,_/



  Operational Security & Host Exposure Assessment Framework — QYVORA OffSec
  https://qyvora.org
  Built in Tamale, Ghana

amina — operational security assessment for the local host

USAGE
  amina recon assess [flags]        run the host assessment (aka amina recon scan)
  amina exploit                     active exploitation (amina has no exploit modules)
  amina report                      produce the assessment report (alias of recon assess)
  amina capabilities [-o json]      machine-readable capability contract
  amina update [flags]              self-update from a verified release
  amina version                     print the build identity

Legacy spellings "amina assess", "amina scan" and a leading flag (amina --simulate)
remain supported.

```

## Example Output (excerpt)

```text
Amina operational security assessment
────────────────────────────────────────────────────────────
  Host: build-01 · linux
  Assessed: 2023-11-14T22:13:20Z
  Depth: standard
  Duration: 1 ms
  Mode: simulation — no live host was read for this report

Summary  5 findings  ·  highest risk HIGH (83)  ·  mean 58
  ▲ High 3  ·  ▲ Low 1  ·  · Informational 1

What this run did not see
  ! Binary Integrity: not assessed (requires depth 3 (running at 2))
  ! Metadata Exposure: not assessed (requires depth 3 (running at 2))
  ! Persistence and Startup: not assessed (requires depth 3 (running at 2))
  ! 5 rule(s) not evaluated (requires depth 3, running at 2): META-001, META-002, PER-001, PER-002, PER-003

Correlated operator identities
```
