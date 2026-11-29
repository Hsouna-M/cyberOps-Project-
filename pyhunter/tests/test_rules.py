import pytest

from pyhunter.rules import load_rules, parse_window


def test_parse_window():
    assert parse_window("60s") == 60
    assert parse_window("5m") == 300
    assert parse_window("10s") == 10


def test_parse_window_rejects_bad_input():
    with pytest.raises(ValueError):
        parse_window("sixty seconds")


def test_load_rules_from_repo_rules_dir():
    rules = load_rules("rules")
    ids = {r["id"] for r in rules}
    assert {"PS-001", "BF-001", "DNS-001"} <= ids
    for r in rules:
        assert "severity" in r
        assert "type" in r


def test_load_rules_rejects_duplicate_ids(tmp_path):
    (tmp_path / "a.yml").write_text(
        "- id: X-1\n  title: a\n  type: port_scan\n  severity: low\n"
    )
    (tmp_path / "b.yml").write_text(
        "- id: X-1\n  title: b\n  type: port_scan\n  severity: low\n"
    )
    with pytest.raises(ValueError, match="duplicate"):
        load_rules(tmp_path)
