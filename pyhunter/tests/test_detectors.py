from pyhunter.detectors import detect_bruteforce, detect_dns_entropy, detect_port_scan
from pyhunter.events import normalize
from pyhunter.ingest.authlog import read_authlog
from pyhunter.ingest.pcap import read_pcap
from pyhunter.rules import load_rules
from tests.fixtures.generate import ATTACKER_IP, write_sample_authlog, write_sample_pcap


def _rule(rules, rule_id):
    return next(r for r in rules if r["id"] == rule_id)


def test_detect_port_scan(tmp_path):
    pcap_path = write_sample_pcap(tmp_path / "s.pcap")
    events = normalize(read_pcap(pcap_path))
    rules = load_rules("rules")

    findings = detect_port_scan(events, _rule(rules, "PS-001"))
    assert len(findings) == 1
    f = findings[0]
    assert f.entity == ATTACKER_IP
    assert f.count >= 10


def test_detect_bruteforce(tmp_path):
    log_path = write_sample_authlog(tmp_path / "a.log")
    events = normalize(read_authlog(log_path, year=2026))
    rules = load_rules("rules")

    findings = detect_bruteforce(events, _rule(rules, "BF-001"))
    assert len(findings) == 1
    f = findings[0]
    assert f.entity == ATTACKER_IP
    assert f.count >= 10
    assert f.details["credential_compromise"] is True
    assert f.details["compromise_ts"] is not None
    assert "labuser" in f.details["target_users"]


def test_bruteforce_does_not_credit_unrelated_success(tmp_path):
    """A later success from the same IP, for a DIFFERENT user and well outside
    the rule window, must not be attributed to this burst (regression test
    for the real lab run where a mistyped-username burst was wrongly marked
    as leading to compromise because of an unrelated later success)."""
    from datetime import datetime, timedelta, timezone

    from pyhunter.detectors import detect_bruteforce
    from pyhunter.events import Event

    start = datetime(2026, 11, 29, 11, 39, 8, tzinfo=timezone.utc)
    events = [
        Event(
            ts=start + timedelta(seconds=i),
            event_type="auth_failure",
            src_ip="192.168.56.10",
            dst_ip=None,
            extra={"user": "labuesr", "port": 40000 + i},
            raw="failure",
        )
        for i in range(10)
    ]
    # Success for a DIFFERENT user, 2 minutes later: well outside the 60s window.
    events.append(
        Event(
            ts=start + timedelta(minutes=2),
            event_type="auth_success",
            src_ip="192.168.56.10",
            dst_ip=None,
            extra={"user": "labuser", "port": 40099},
            raw="success",
        )
    )
    events = normalize(events)
    rules = load_rules("rules")
    findings = detect_bruteforce(events, _rule(rules, "BF-001"))

    assert len(findings) == 1
    assert findings[0].details["credential_compromise"] is False
    assert findings[0].details["compromise_ts"] is None


def test_bruteforce_detects_two_separate_bursts_from_same_ip():
    """Regression test for the real lab run: a mistyped-username burst
    followed, well over a minute later, by a second burst against the
    correct username that succeeds. Both must be reported as separate
    findings -- a single "flag once per source IP" rule would wrongly
    swallow the second, successful burst."""
    from datetime import datetime, timedelta, timezone

    from pyhunter.detectors import detect_bruteforce
    from pyhunter.events import Event

    def failures(user, start, n, src="192.168.56.10"):
        return [
            Event(
                ts=start + timedelta(seconds=i * 2),
                event_type="auth_failure",
                src_ip=src,
                dst_ip=None,
                extra={"user": user, "port": 34000 + i},
                raw=f"failure {user} #{i}",
            )
            for i in range(n)
        ]

    burst1_start = datetime(2026, 11, 29, 11, 39, 8, tzinfo=timezone.utc)
    burst2_start = datetime(2026, 11, 29, 11, 40, 57, tzinfo=timezone.utc)  # 109s later
    events = failures("labuesr", burst1_start, 10) + failures("labuser", burst2_start, 10)
    events.append(
        Event(
            ts=burst2_start + timedelta(seconds=25),
            event_type="auth_success",
            src_ip="192.168.56.10",
            dst_ip=None,
            extra={"user": "labuser", "port": 34099},
            raw="success labuser",
        )
    )
    events = normalize(events)
    rules = load_rules("rules")
    findings = detect_bruteforce(events, _rule(rules, "BF-001"))

    assert len(findings) == 2
    first, second = sorted(findings, key=lambda f: f.first_seen)
    assert first.details["target_users"] == ["labuesr"]
    assert first.details["credential_compromise"] is False
    assert second.details["target_users"] == ["labuser"]
    assert second.details["credential_compromise"] is True


def test_detect_dns_entropy_flags_only_suspicious(tmp_path):
    pcap_path = write_sample_pcap(tmp_path / "s.pcap")
    events = normalize(read_pcap(pcap_path))
    rules = load_rules("rules")

    findings = detect_dns_entropy(events, _rule(rules, "DNS-001"))
    assert len(findings) == 1
    f = findings[0]
    # 10 random 12-char labels are generated; entropy-based detection has an
    # inherent false-negative risk, since a short random string can by chance
    # land under the threshold (e.g. a label with a repeated character pair).
    # At least 9 of the 10 must still be caught.
    assert 9 <= f.count <= 10
    assert all(d.endswith("evil.test") for d in f.indicators["domain"])
    assert "example.com" not in f.indicators["domain"]


def test_no_false_positive_on_benign_traffic(tmp_path):
    """A couple of normal DNS lookups alone must not trigger anything."""
    from tests.fixtures.generate import build_benign_dns_packets
    from scapy.all import wrpcap

    pcap_path = tmp_path / "benign.pcap"
    wrpcap(str(pcap_path), build_benign_dns_packets())
    events = normalize(read_pcap(pcap_path))
    rules = load_rules("rules")

    assert detect_dns_entropy(events, _rule(rules, "DNS-001")) == []
    assert detect_port_scan(events, _rule(rules, "PS-001")) == []
