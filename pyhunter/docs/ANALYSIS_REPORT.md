# PyHunter — Analysis Report

**Module:** CyberOps — ING-5-SSIR-S9-P3, Project 2 (PyHunter)
**Analyst:** Hassouna Mohamed Aziz
**Date of analysis:** 2026-11-29


---

## 1. Scenario

A small lab network was built with Vagrant/VirtualBox: two Ubuntu 22.04 VMs on an
isolated internal network (`192.168.56.0/24`), with no route to the host or the
internet.

| Role     | IP                | Services                                                                                                  |
| -------- | ----------------- | --------------------------------------------------------------------------------------------------------- |
| Attacker | `192.168.56.10` | nmap, hydra, dig                                                                                          |
| Victim   | `192.168.56.20` | openssh-server (password auth enabled for the lab), dnsmasq (`*.evil.test` → `10.66.66.66`), tcpdump |

Three attack techniques were executed from the attacker VM against the victim,
captured end-to-end with `tcpdump` on the victim's `enp0s8` interface, and the
victim's `/var/log/auth.log` was collected afterward. PyHunter then analysed
both files offline, with no SIEM involved.

## 2. Evidence integrity

| File             | SHA-256                                                              | Size          |
| ---------------- | -------------------------------------------------------------------- | ------------- |
| `capture.pcap` | `b194aa6b2628e9e8726ad5c9acdc273f094a2e7c76ee42f862ea1972d28edecb` | 211,932 bytes |
| `auth.log`     | `5189248e7557c6eb455c0e250c47bf9d539162ff965778624845f19e86b45c6f` | 37,748 bytes  |

Hashes were computed immediately after copying the files out of the victim VM
(`evidence/lab-run-1/SHA256SUMS`), before any analysis. All work in this report
is performed on these copies; the originals were not modified.

**Capture window:** 2,349 packets, 2026-11-29 11:23:15Z → 11:49:16Z (`capinfos`).
**auth.log baseline (before the attack):** 232 lines, 1 pre-existing
"Failed password" line (noted in `notes/step1-baseline.txt`, taken at 11:28:28Z,
before any attack activity) — subtracted from attack-attributable counts below.

## 3. Timeline (UTC)

| Time               | Event                                                                                                                      | Source                    |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------- | ------------------------- |
| 11:28:28           | Baseline taken; capture running, no attack traffic yet                                                                     | tcpdump/auth.log baseline |
| 11:32:25           | TCP SYN scan, 10 distinct ports (25, 80, 110, 111, 135, 143, 443, 445, 587, 993) from `192.168.56.10`                    | `capture.pcap`          |
| 11:39:08–11:39:13 | SSH brute force, 10 failed logins for a mistyped username (`labuesr`) from `192.168.56.10`                             | `auth.log`              |
| 11:40:57–11:41:03 | SSH brute force, 9 failed logins for `labuser` from `192.168.56.10`                                                    | `auth.log`              |
| 11:41:01           | Successful SSH login as `labuser` from `192.168.56.10` (password `password123`, found by the second burst)           | `auth.log`              |
| 11:49:11–11:49:15 | 15 DNS queries for random 12-character subdomains of `evil.test` from `192.168.56.10`, all resolved to `10.66.66.66` | `capture.pcap`          |

Full attack notes and terminal screenshots: `pyhunter-lab/notes/attackNotes/`.

## 4. Findings (PyHunter output)

Generated with:

```
pyhunter --pcap evidence/lab-run-1/capture.pcap --authlog evidence/lab-run-1/auth.log \
          --rules rules --out evidence/lab-run-1/pyhunter_report --offline --year 2026
```

Full machine-readable output: `evidence/lab-run-1/pyhunter_report/report.json` /
`report.html`.

### 4.1 PS-001 — TCP port scan (T1046, medium)

- **Source IP:** 192.168.56.10
- **Window:** 11:32:25.844524Z → 11:32:25.844720Z (under 1 ms — a fast SYN scan)
- **Evidence:** 10 distinct destination ports hit from a single source port
  (57395), including well-known service ports (80 HTTP, 443 HTTPS, 445 SMB,
  993 IMAPS, ...) that are not actually open on this minimal victim image —
  consistent with `nmap -sS` probing for open services rather than a normal
  client connection.
- **Kill Chain phase:** Reconnaissance.

### 4.2 BF-001 — SSH brute force (T1110, high)

- **Burst 1:** 10 failed logins for `labuesr` in 5 seconds (11:39:08–11:39:13).
  `credential_compromise: false` — no successful login followed this burst
  within its own 60-second window, for this username. This burst *failed*,
  because `labuesr` does not exist (a typo), not because defenses stopped it.
- **Burst 2:** 9 failed logins for `labuser` in 6 seconds (11:40:57–11:41:03),
  followed one second later by a successful login for `labuser` at 11:41:01.
  **This burst falls one attempt short of the 10-failure threshold and is
  therefore not reported as a separate PyHunter finding** — a known limitation
  of count-based brute-force detection (see §6). It is documented here from
  the raw `auth.log` evidence, since the investigation must not stop at what
  the automated rule alone caught.
- **Kill Chain phase:** Credential Access → Initial Access (valid account
  obtained).

### 4.3 DNS-001 — Suspicious high-entropy DNS queries (T1071.004, medium)

- **Source IP:** 192.168.56.10
- **Window:** 11:49:11.23Z → 11:49:15.89Z, 15 queries
- **Evidence:** every queried name is a random 12-character label under
  `evil.test` (e.g. `wxk8tyvm04s1.evil.test`), all resolved to `10.66.66.66`
  by the lab's `dnsmasq`. Random, high-Shannon-entropy subdomains at a
  regular cadence are the classic signature of DNS tunneling / a Domain
  Generation Algorithm used for C2 communication rather than ordinary name
  resolution.
- **Kill Chain phase:** Command and Control (simulated).

### 4.4 CTI enrichment

This run used `--offline`, so `192.168.56.10` and the `evil.test` subdomains
were not queried against VirusTotal (private lab IPs and a fake TLD
would return no useful result anyway — see `enrichment` in `report.json`,
all marked `not_enriched`). In a real engagement the same command without
`--offline` (and `VT_API_KEY` set) enriches any public IOC automatically.

## 5. Attribution and impact

- **Single attacker source:** all three techniques originate from
  `192.168.56.10` within a 17-minute window (11:32–11:49Z), consistent with
  one actor conducting recon → credential access → (simulated) C2, in that
  order — the expected Cyber Kill Chain progression.
- **Impact:** the `labuser` account on `192.168.56.20` was compromised
  (valid SSH credentials obtained and used). No lateral movement or data
  exfiltration was observed in this capture window; the DNS activity is a
  C2-channel simulation, not real tunneled data.

## 6. Limitations (for the investigation-quality grading criterion)

1. **Count-based brute-force detection has a false-negative floor.** A burst
   with fewer failures than the configured threshold (here, 9 vs. 10) is not
   flagged even if it succeeds — §4.2, burst 2. Lowering the threshold to
   catch this one case would increase false positives elsewhere; a better
   production rule would also alert on *any* success immediately preceded by
   failed attempts from the same source, regardless of count.
2. **Entropy-based DNS detection is probabilistic.** A short random string can
   by chance fall under the entropy threshold (documented in the project
   README with a concrete example from the test fixtures).
3. **No EVTX/Windows log support** in this run (out of the minimum-required
   scope; WinSentinel covers Windows-host detection separately).
4. **PyHunter's `tcpdump` timestamps are UTC**, but terminal tools default to
   local display time; all times in this report were normalized to UTC
   (`TZ=UTC`) to avoid the apparent ~1h offset that affected an earlier
   screenshot (CET host display vs. UTC VM clock — see `notes/`).
