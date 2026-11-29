from pathlib import Path

from pyhunter.ingest.authlog import read_authlog

FIXTURES = Path(__file__).parent / "fixtures"


def test_parses_failures_and_success(tmp_path):
    from tests.fixtures.generate import write_sample_authlog

    log_path = write_sample_authlog(tmp_path / "auth.log")
    events = read_authlog(log_path, year=2026)

    failures = [e for e in events if e.event_type == "auth_failure"]
    successes = [e for e in events if e.event_type == "auth_success"]

    assert len(failures) == 15
    assert len(successes) == 1
    assert failures[0].src_ip == "192.168.56.10"
    assert failures[0].extra["user"] == "labuser"
    assert successes[0].extra["user"] == "labuser"


def test_ignores_unrelated_lines(tmp_path):
    log_path = tmp_path / "auth.log"
    log_path.write_text(
        "Nov 29 11:00:00 victim CRON[1]: pam_unix(cron:session): session opened\n"
        "Nov 29 11:00:01 victim sshd[2]: Failed password for root from 10.0.0.5 port 22 ssh2\n"
    )
    events = read_authlog(log_path, year=2026)
    assert len(events) == 1
    assert events[0].extra["user"] == "root"
