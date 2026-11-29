# CyberOps — Project 2: PyHunter

**Module:** ING-5-SSIR-S9-P3 · **Class:** ING-5-SSIR-J · **Supervisor:** Pr. HDIJI Tarek
**Academic year:** 2026 – 2027

This repository contains everything produced for Project 2 ("PyHunter") of the
CyberOps module: a working command-line tool, a real attack lab used to
generate genuine (not only synthetic) evidence, and the written deliverables.

**The graded submission file** (cover page, diagrams, screenshots, full
write-up) is `PyHunter_Academic_Report.docx`, sent directly to the professor —
it is not committed to this repository (see "Why the .docx isn't in git"
below). The markdown sources it is built from **are** in this repo, under
`pyhunter/docs/`.

## Repository layout

```
.
├── pyhunter/                   The tool itself (see pyhunter/README.md for full detail)
│   ├── src/pyhunter/           Python package: ingestion, detection, enrichment, report, CLI
│   ├── rules/                  YAML detection rules (PS-001, BF-001, DNS-001)
│   ├── tests/                  22 pytest tests + synthetic data generator
│   └── docs/
│       ├── ANALYSIS_REPORT.md       Scenario, evidence, timeline, findings, limitations
│       ├── RESPONSE_PROCEDURE.md    NIST SP 800-61r2 incident response
│       └── assets/                  Diagrams/screenshots embedded in the .docx report
│
└── pyhunter-lab/                The attack lab used to generate REAL evidence
    ├── Vagrantfile              2-VM isolated lab definition (attacker + victim)
    ├── notes/                   Attack timeline, screenshots, architecture diagrams
    └── evidence/lab-run-1/      Preserved, SHA-256-hashed capture.pcap + auth.log
                                 + the PyHunter report generated from them
```

## What was actually done (quick summary for grading)

1. **Built a tool**, not just a script: a proper Python package (`pyhunter/`)
   installable with `pip install -e .`, exposing a `pyhunter` CLI command.
2. **Built a real attack lab** with Vagrant/VirtualBox (two Ubuntu VMs, fully
   isolated private network) instead of relying only on synthetic test data.
3. **Executed three real attacks** from the attacker VM against the victim VM:
   an `nmap` port scan, an SSH brute force with Hydra, and a burst of
   high-entropy DNS queries (DGA/tunneling simulation) — see
   `pyhunter-lab/notes/attackNotes/` for the terminal screenshots.
4. **Captured and preserved the evidence honestly**: `tcpdump` ran throughout,
   `auth.log` was copied out afterward, and both files were hashed (SHA-256)
   immediately, before any analysis — see `pyhunter-lab/evidence/lab-run-1/SHA256SUMS`.
5. **Ran the tool against that real evidence** (not only the synthetic test
   fixtures) and manually cross-checked every finding against the raw
   `auth.log`/`capture.pcap` and the attack timeline, to confirm the tool's
   output was actually correct — this caught and fixed two real bugs during
   development (see `pyhunter/README.md`, "Development notes").
6. **Wrote up the results**: an analysis report, a NIST-aligned incident
   response procedure, and the final academic report document.

## Where to find things, by question

| Question | Answer |
|---|---|
| How do I run the tool myself? | `pyhunter/README.md` → "Setup" and "Usage" |
| What does each detection rule check? | `pyhunter/rules/*.yml` + `pyhunter/README.md` → "Detections" |
| How was the evidence collected, and is it trustworthy? | `pyhunter/docs/ANALYSIS_REPORT.md` §2 ("Evidence integrity"), `pyhunter-lab/evidence/lab-run-1/SHA256SUMS` |
| What happened, minute by minute? | `pyhunter/docs/ANALYSIS_REPORT.md` §3 ("Timeline") |
| What would a SOC do about this incident? | `pyhunter/docs/RESPONSE_PROCEDURE.md` |
| Are there limitations / things that didn't work perfectly? | `pyhunter/docs/ANALYSIS_REPORT.md` §6, `pyhunter/README.md` → "Known limitation" |
| How do I reproduce the lab itself? | `pyhunter-lab/Vagrantfile` (run `vagrant up` from `pyhunter-lab/`) |
| Proof the tests actually pass? | `cd pyhunter && pytest -q` → 22 passed |

## Why the `.docx` isn't in git

`pyhunter/docs/PyHunter_Academic_Report.docx` is a generated build artifact
(assembled by `pyhunter/docs/build_docx.py` from the markdown reports and the
images in `pyhunter/docs/assets/`), not hand-authored content. Following the
same convention as not committing compiled binaries or a `.venv`, the source
(markdown + script + assets) is tracked here; the rendered `.docx` is sent to
the professor directly instead of being duplicated in the repository.
