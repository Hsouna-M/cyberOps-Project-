import json

from pyhunter.cli import main
from tests.fixtures.generate import write_sample_authlog, write_sample_pcap


def test_end_to_end_offline(tmp_path, monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    pcap_path = write_sample_pcap(tmp_path / "capture.pcap")
    log_path = write_sample_authlog(tmp_path / "auth.log")
    out_dir = tmp_path / "out"

    rc = main(
        [
            "--pcap",
            str(pcap_path),
            "--authlog",
            str(log_path),
            "--rules",
            "rules",
            "--out",
            str(out_dir),
            "--offline",
            "--year",
            "2026",
        ]
    )
    assert rc == 0

    report = json.loads((out_dir / "report.json").read_text())
    assert report["meta"]["event_count"] > 0
    rule_ids = {f["rule_id"] for f in report["findings"]}
    assert rule_ids == {"PS-001", "BF-001", "DNS-001"}  # all 3 minimum detections fired

    html = (out_dir / "report.html").read_text()
    assert "PyHunter analysis report" in html
    assert "BF-001" in html


def test_requires_at_least_one_input(tmp_path):
    import pytest

    with pytest.raises(SystemExit):
        main(["--rules", "rules", "--out", str(tmp_path / "out")])
