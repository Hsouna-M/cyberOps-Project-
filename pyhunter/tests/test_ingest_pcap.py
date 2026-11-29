from pyhunter.ingest.pcap import read_pcap
from tests.fixtures.generate import write_sample_pcap


def test_reads_syn_and_dns_events(tmp_path):
    pcap_path = write_sample_pcap(tmp_path / "sample.pcap")
    events = read_pcap(pcap_path)

    syns = [e for e in events if e.event_type == "tcp_syn"]
    dns = [e for e in events if e.event_type == "dns_query"]

    assert len(syns) == 15
    assert {e.extra["dst_port"] for e in syns} == set(range(1000, 1015))
    assert len(dns) == 12  # 10 high-entropy + 2 benign
    assert any(e.extra["qname"].endswith("evil.test") for e in dns)
    assert any(e.extra["qname"] == "example.com" for e in dns)
