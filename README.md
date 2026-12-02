# CyberOps — Project 2: PyHunter

**Module:** ING-5-SSIR-S9-P3 · **Class:** ING-5-SSIR-J · **Supervisor:** Pr. HDIJI Tarek
**Academic year:** 2026 – 2027

Project 2 of the CyberOps module: a command-line tool that analyses PCAP
captures and `auth.log` files, the Vagrant lab used to produce test evidence,
and the written reports.

## Repository layout

```
.
├── pyhunter/                   The tool (see pyhunter/README.md)
│   ├── src/pyhunter/           Ingestion, detection, enrichment, report, CLI
│   ├── rules/                  YAML detection rules (PS-001, BF-001, DNS-001)
│   ├── tests/                  22 pytest tests + synthetic data generator
│   └── docs/
│       ├── ANALYSIS_REPORT.md       Scenario, evidence, timeline, findings, limitations
│       ├── RESPONSE_PROCEDURE.md    NIST SP 800-61r2 incident response
│       └── assets/                  Diagrams and screenshots used in the report
│
└── pyhunter-lab/               Attack lab
    ├── Vagrantfile             Two isolated VMs (attacker + victim)
    ├── notes/                  Attack timeline, screenshots, diagrams
    └── evidence/lab-run-1/     capture.pcap + auth.log (SHA-256 hashed)
                                and the PyHunter report generated from them
```

## Work done

1. Wrote PyHunter as a Python package (`pip install -e .`) with a `pyhunter` CLI.
2. Set up a lab of two Ubuntu VMs on an isolated private network (Vagrant/VirtualBox).
3. Ran three attacks from the attacker VM: an `nmap` port scan, an SSH brute
   force with Hydra, and high-entropy DNS queries (DGA/tunneling simulation).
   Screenshots are in `pyhunter-lab/notes/attackNotes/`.
4. Captured traffic with `tcpdump`, copied `auth.log` from the victim, and
   hashed both files before analysis (`pyhunter-lab/evidence/lab-run-1/SHA256SUMS`).
5. Ran PyHunter on this evidence and checked each finding against the raw
   files and the attack timeline. This found two bugs, which were fixed
   (see `pyhunter/README.md`, "Development notes").
6. Wrote the analysis report and the incident response procedure.

## Where to find things

| Topic                         | Location                                                                    |
| ----------------------------- | --------------------------------------------------------------------------- |
| Install and run the tool      | `pyhunter/README.md` → "Setup" and "Usage"                                  |
| Detection rules               | `pyhunter/rules/*.yml`, `pyhunter/README.md` → "Detections"                 |
| Evidence collection and hashes | `pyhunter/docs/ANALYSIS_REPORT.md` §2, `pyhunter-lab/evidence/lab-run-1/SHA256SUMS` |
| Attack timeline               | `pyhunter/docs/ANALYSIS_REPORT.md` §3                                       |
| Incident response             | `pyhunter/docs/RESPONSE_PROCEDURE.md`                                       |
| Limitations                   | `pyhunter/docs/ANALYSIS_REPORT.md` §6                                       |
| Rebuild the lab               | `cd pyhunter-lab && vagrant up`                                             |
| Run the tests                 | `cd pyhunter && pytest -q` (22 tests)                                       |
