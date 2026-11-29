from pyhunter.enrich.cache import Cache
from pyhunter.enrich.virustotal import VirusTotalClient


def test_offline_mode_never_calls_network(tmp_path, monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    cache = Cache(tmp_path / "cache.json")
    client = VirusTotalClient(cache=cache, offline=True)

    result = client.enrich_ip("203.0.113.1")
    assert result["status"] == "not_enriched"


def test_no_api_key_falls_back_to_offline(tmp_path, monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    cache = Cache(tmp_path / "cache.json")
    client = VirusTotalClient(cache=cache, offline=False)
    assert client.offline is True


def test_cache_roundtrip(tmp_path):
    path = tmp_path / "cache.json"
    cache = Cache(path)
    cache.set("ip:1.2.3.4", {"status": "enriched", "malicious": 3})
    cache.save()

    reloaded = Cache(path)
    assert reloaded.get("ip:1.2.3.4") == {"status": "enriched", "malicious": 3}


def test_cache_respects_ttl(tmp_path):
    cache = Cache(tmp_path / "cache.json")
    cache.set("ip:1.2.3.4", {"status": "enriched"})
    assert cache.get("ip:1.2.3.4", ttl=0) is None
    assert cache.get("ip:1.2.3.4", ttl=3600) is not None
