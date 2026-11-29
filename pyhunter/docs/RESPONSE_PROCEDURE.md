# PyHunter — Response Procedure

Based on the findings in `ANALYSIS_REPORT.md`, following NIST SP 800-61r2
incident handling phases. Written for the SOC team as the operational
follow-up to PyHunter's automated detection; the lab environment is
simulated, so "actions" below describe what a real SOC would do, with
lab-equivalent commands noted where applicable.

## Incident summary

| Field | Value |
|---|---|
| Incident ID | LAB-2026-11-29-001 |
| Detected by | PyHunter (PS-001, BF-001), manual log review (burst 2) |
| Source IP | 192.168.56.10 |
| Affected host | 192.168.56.20 (`victim`) |
| Affected account | `labuser` |
| Severity | High (credential compromise confirmed) |
| Status | Contained (simulated) |

---

## 1. Preparation (pre-existing, not re-run here)
- Isolated lab network with no route to production or the internet.
- `tcpdump` running continuously on the victim; `auth.log` retained.
- PyHunter deployed and its 3 detection rules (PS-001, BF-001, DNS-001)
  version-controlled in `rules/`.

## 2. Detection and analysis
Already performed — see `ANALYSIS_REPORT.md`. Summary:
1. Port scan at 11:32:25Z (reconnaissance).
2. Two SSH brute-force bursts at 11:39Z and 11:40–41Z; the second succeeded.
3. High-entropy DNS queries at 11:49Z (possible C2 channel).

**Decision:** combined evidence (scan → credential compromise → suspicious
DNS) crosses the "≥ 70 = critical, validate then contain" threshold from the
project's risk-scoring rule (EF-04/EF-05 in the SOAR playbook spec) — this
would trigger mandatory analyst validation before containment in production.

## 3. Containment

**Short-term (do first, lowest-risk-of-disruption actions):**
1. Block the attacker IP at the host/network firewall.
   ```
   sudo ufw deny from 192.168.56.10 to any
   ```
2. Disable the compromised account pending investigation.
   ```
   sudo passwd -l labuser
   ```
3. Kill any active sessions from the attacker IP.
   ```
   who | awk '$0 ~ /192.168.56.10/ {print $2}' | xargs -r -I{} sudo pkill -KILL -t {}
   ```

**Long-term containment:**
4. Disable SSH password authentication network-wide; require key-based auth
   only (this lab intentionally enabled password auth; a production host
   should not).
   ```
   # /etc/ssh/sshd_config.d/99-lab.conf
   PasswordAuthentication no
   ```
5. Add the attacker IP and the observed C2 domain pattern (`*.evil.test`) to
   a blocklist / DNS sinkhole.

## 4. Eradication
1. Reset the `labuser` password (do not just unlock it) once investigation
   confirms no further compromise beyond credential theft.
   ```
   sudo passwd labuser
   ```
2. Audit for persistence planted via the compromised account: check
   `~/.ssh/authorized_keys`, crontab, and `systemd --user` units for
   unauthorized entries.
   ```
   sudo -u labuser crontab -l
   cat /home/labuser/.ssh/authorized_keys
   ```
3. Review all commands run by `labuser` during the compromise window
   (11:41Z onward) via shell history / auditd if available.
4. Confirm the DNS queries at 11:49Z had no actual payload beyond the
   lookup itself (in this lab, confirmed: no follow-up TCP/UDP data
   exchange with `10.66.66.66` was observed in the capture).

## 5. Recovery
1. Re-enable the account only after step 4 is clean, with the new password
   and (in production) MFA enabled.
2. Re-enable the firewall rule removal only after confirming the source is
   no longer active, or keep the block permanent if the source has no
   legitimate reason to reach this host.
3. Monitor the account and host for 72 hours post-recovery for repeat
   attempts from the same or related IPs.
4. Verify PyHunter's rules still cover the attack pattern observed
   (they did here); no rule changes required for this incident.

## 6. Post-incident activity (lessons learned)
1. **Root cause:** password authentication was enabled on an
   internet/lab-reachable SSH service with a weak, guessable password
   (`password123`, 10th entry in a 10-word test list). In production this
   would be flagged by a password policy check before an incident occurs.
2. **Detection gap identified:** the successful brute-force burst (9
   failures) fell just under PyHunter's BF-001 threshold (10). **Action
   item:** add a secondary rule that alerts on *any* successful SSH login
   immediately preceded (within the same window) by ≥1 failed attempt from
   the same source IP, regardless of count — this would have caught burst 2
   independently of the volumetric threshold.
3. **What worked:** the port scan and DNS-tunneling-pattern detections
   fired correctly and with accurate timestamps, enabling a full
   reconstruction of the attack timeline from Recon through Initial
   Access to (simulated) C2.
4. **Documentation:** evidence was hashed immediately after collection
   (chain of custody) and analysis was performed only on copies — no
   changes needed to this process.

## 7. Notification
- **SOC team:** notified of incident LAB-2026-11-29-001, summary above.
- **Account owner (`labuser`):** notified of the compromise, instructed to
  use a new, unique password going forward.
- Closure report: this document plus `ANALYSIS_REPORT.md`.
