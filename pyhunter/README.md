# PyHunter

Offline PCAP and `auth.log` analysis tool, with Threat Intelligence enrichment
via VirusTotal. CyberOps project 2 (ING-5-SSIR-S9-P3), class ING-5-SSIR-J.

No SIEM required: PyHunter reads evidence files after the fact and produces
an HTML + JSON report mapped to MITRE ATT&CK.

> See `../README.md` (repository root) for the overall project map covering
> both this tool and the attack lab (`../pyhunter-lab/`) used to generate the
> real evidence it was tested against.

## What this project actually contains

This is not a tool that only passes its own test fixtures. Three things were
built and connected end to end:

1. **The tool** (this folder): a real installable Python package with a CLI,
   not a single script — `src/pyhunter/` below.
2. **A real attack lab** (`../pyhunter-lab/`): two Vagrant/VirtualBox VMs on an
   isolated network, where an actual port scan, SSH brute force and
   high-entropy DNS burst were executed and captured with `tcpdump`.
3. **Validation against that real capture**: the tool was run on the actual
   `capture.pcap`/`auth.log` it produced, and every finding was manually
   cross-checked against the raw log lines and the attacker's own terminal
   screenshots — not just trusted because the code "looked right" or because
   synthetic tests passed. This process found two real bugs, both fixed and
   covered by regression tests (see "Development notes" below).

## Pipeline

```
Ingestion (pcap, auth.log) -> Normalization -> Detection (YAML rules)
  -> Enrichment (VirusTotal + local cache) -> Report (HTML + JSON)
```

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Optional, for live enrichment (never required — the tool works fully offline):

```bash
export VT_API_KEY=your_virustotal_api_key   # never hardcode this
```

## Usage

```bash
pyhunter --pcap capture.pcap --authlog auth.log --rules rules --out report
```

- `--offline` forces cache-only enrichment (no network calls at all).
- `--year YYYY` sets the year assumed for `auth.log`'s syslog timestamps
  (they have no year field); defaults to the current UTC year.
- At least one of `--pcap` / `--authlog` is required.

Output: `report/report.json`, `report/report.html`, `report/vt_cache.json`.

## Detections (minimum required: 3)

| Rule ID     | Type                | Source   | What it catches                                                              |
| ----------- | ------------------- | -------- | ---------------------------------------------------------------------------- |
| `PS-001`  | `port_scan`       | pcap     | >= N distinct dest. ports from one source IP within a time window            |
| `BF-001`  | `auth_bruteforce` | auth.log | >= N failed SSH logins from one source IP within a time window               |
| `DNS-001` | `dns_entropy`     | pcap     | DNS queries whose subdomain label has high Shannon entropy (DGA / tunneling) |

Rules are YAML (`rules/*.yml`): thresholds, windows, severity and the ATT&CK
technique id are all configurable there, without touching the Python code.
The detection *logic* per rule `type` lives in `src/pyhunter/detectors.py`.

**Known limitation:** entropy-based detection is probabilistic. A short
random string can, by chance, land under the threshold (e.g. it happens
to contain a repeated character). This is a real false-negative risk,
documented here rather than hidden by tuning the threshold to fit test data.

## Tests

```bash
pytest -q
```

Tests run against synthetic fixtures generated on the fly
(`tests/fixtures/generate.py`, via `scapy`) — no lab VMs needed to run
the suite. They cover: ingestion parsing, each detector (including a
no-false-positive case on benign traffic), rule loading, the enrichment
cache/offline fallback, and a full CLI end-to-end run.

## Project layout

```
pyproject.toml           Package metadata, dependencies, `pyhunter` CLI entry point
requirements.txt         Same dependencies, plain pip form

rules/                   YAML detection rules — configuration, not code
  port_scan.yml            PS-001: >=10 distinct dest. ports / 10s  -> T1046
  bruteforce.yml            BF-001: >=10 failed SSH logins / 60s     -> T1110
  dns_entropy.yml           DNS-001: high-entropy DNS subdomain       -> T1071.004

src/pyhunter/             The package (installed as the `pyhunter` command)
  events.py                 Common event schema (Event) + normalize() = time-sort
  ingest/
    pcap.py                   Reads .pcap with scapy -> tcp_syn + dns_query events
    authlog.py                Regex-parses auth.log  -> auth_failure/auth_success events
  entropy.py                 Shannon entropy, used by the DNS rule
  rules.py                   Loads/validates YAML rules, parses "60s"/"5m" windows
  detectors.py                Detection logic per rule type + the Finding dataclass
                               (burst detection via a shared _find_bursts() helper)
  enrich/
    cache.py                   Local JSON cache for CTI lookups (with TTL)
    virustotal.py               VirusTotal client; auto-falls back to offline mode
                                 if no VT_API_KEY is set
  report/
    html.py                     Hand-rolled HTML report (no template engine dependency)
    json_report.py               JSON report (machine-readable, same data)
  cli.py                      argparse entry point: wires ingestion -> normalization
                               -> detection -> enrichment -> report together

tests/                    22 pytest tests (see "Tests" below)
  fixtures/generate.py      Synthetic pcap + auth.log generator (scapy), used by
                             tests so the suite needs no VMs to run

docs/                     Written deliverables (see repo root README for the index)
  ANALYSIS_REPORT.md        Scenario, evidence, timeline, findings, limitations
  RESPONSE_PROCEDURE.md     NIST SP 800-61r2 incident response procedure
  build_docx.py             Generates the final academic .docx from the above
                             + docs/assets/*.png (not tracked in git; see repo root README)
  assets/                   Diagrams and attack screenshots used in the .docx
```

## Reports (deliverables)

- `docs/ANALYSIS_REPORT.md` — scenario, evidence, timeline, findings, Kill
  Chain mapping, limitations.
- `docs/RESPONSE_PROCEDURE.md` — NIST SP 800-61r2-aligned containment,
  eradication, recovery and lessons-learned for the real lab incident.

## Development notes: bugs found while validating against real evidence

Running the tool against the lab's actual capture (not only the synthetic
test fixtures) surfaced two real issues, which were fixed and are now covered
by regression tests:

1. **Missed a second attack burst from the same source IP.** The original
   brute-force/port-scan detectors flagged a given source IP only once,
   ever. The real `auth.log` contains *two* separate SSH brute-force bursts
   from the same attacker IP (one against a mistyped username, a second
   against the correct one, which succeeded) — the old logic would have
   silently reported only the first and missed the one that actually
   succeeded. Fixed with `_find_bursts()` in `detectors.py`, which detects
   non-overlapping bursts instead of flagging a source once and stopping.
   See `tests/test_detectors.py::test_bruteforce_detects_two_separate_bursts_from_same_ip`.
2. **A too-naive "credential compromise" correlation.** The brute-force
   detector originally marked a burst as having led to compromise if *any*
   later SSH success occurred from the same IP — which wrongly credited an
   unrelated, later success to an earlier burst that had actually failed
   outright (wrong username). Fixed to require the success to fall within
   the burst's own time window and target one of the usernames that burst
   attacked. See
   `tests/test_detectors.py::test_bruteforce_does_not_credit_unrelated_success`.

Both fixes are documented with their reasoning directly in `detectors.py` and
cross-referenced in `docs/ANALYSIS_REPORT.md` §6 ("Limitations"), including
one case that turned out **not** to be a bug: the real second brute-force
burst has only 9 failed attempts before succeeding, one short of the
configured 10-failure threshold, so it is correctly *not* flagged as its own
finding — a genuine, documented limitation of count-based detection, not
something the threshold was tuned to hide.

## Real lab evidence

This tool was validated against a real two-VM lab capture (see
`../pyhunter-lab/`): an nmap port scan, an SSH brute force via Hydra, and
high-entropy DNS queries against a `dnsmasq` test zone. See
`../pyhunter-lab/notes/` for the attack timeline and
`../pyhunter-lab/evidence/lab-run-1/` for the preserved, hashed pcap and
auth.log plus the generated report.
