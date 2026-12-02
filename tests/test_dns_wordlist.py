import asyncio
import pytest
from ai_exposure.discovery import wordlist
from ai_exposure.models import ScanOptions
from ai_exposure.scanner import build_host_list
from ai_exposure import scanner


def fake(resolving):
    async def r(n):
        return n in resolving
    return r


def run(c):
    return asyncio.run(c)


def test_core_labels_shape():
    assert len(wordlist.CORE_LABELS) == 71
    assert len(set(wordlist.CORE_LABELS)) == len(wordlist.CORE_LABELS)
    assert {"n8n", "dify", "librechat", "langfuse", "openwebui", "litellm-proxy", "comfyui"} <= set(wordlist.CORE_LABELS)
    assert not set(wordlist.LAB_LABELS) - {"gradio", "streamlit", "jupyter", "api"} & set(wordlist.CORE_LABELS)
    assert "keys" not in wordlist.CORE_LABELS and "ai-test" not in wordlist.CORE_LABELS


def test_subset_resolves_in_label_order():
    hits = run(wordlist.discover("Example.com.", resolver=fake({"gradio.example.com", "ai.example.com"})))
    assert hits == ["ai.example.com", "gradio.example.com"]


def test_no_resolve_empty():
    assert run(wordlist.discover("example.com", resolver=fake(set()))) == []


def test_resolver_exception_is_miss():
    async def boom(n):
        raise RuntimeError("x")
    assert run(wordlist.discover("example.com", ["ai"], resolver=boom)) == []


def test_custom_labels_and_ipv6_only_host():
    # resolver abstraction: AAAA-only host just returns True
    hits = run(wordlist.discover("ai-test.example.com", wordlist.LAB_LABELS, resolver=fake({"keys.ai-test.example.com"})))
    assert hits == ["keys.ai-test.example.com"]


def test_merge_order_and_dedupe():
    hosts = build_host_list("example.com", ["x.example.com", "ai.example.com"], ["crt.example.com", "ai.example.com"],
                            50, ["ai.example.com", "llm.example.com"])
    assert hosts == ["example.com", "x.example.com", "ai.example.com", "llm.example.com", "crt.example.com"]


def test_max_hosts_keeps_root_and_extras_first():
    hosts = build_host_list("example.com", ["x.example.com"], ["crt.example.com"], 3, ["ai.example.com", "llm.example.com"])
    assert hosts == ["example.com", "x.example.com", "ai.example.com"]


def test_backcompat_signature():
    assert build_host_list("example.com", [], ["a.example.com"], 10) == ["example.com", "a.example.com"]


def test_default_off():
    assert ScanOptions(domain="example.com").use_dns_wordlist is False


def test_scan_stream_crtsh_off_wordlist_on(monkeypatch):
    calls = {}

    async def fake_discover(root, labels=None, **kw):
        calls["labels"] = labels
        return ["ai.example.com"]

    async def fake_probe(hosts, *a, **kw):
        calls["hosts"] = list(hosts)
        return []

    monkeypatch.setattr(wordlist, "discover", fake_discover)
    monkeypatch.setattr(scanner.http_probe, "probe_all", fake_probe, raising=False)
    opts = ScanOptions(domain="example.com", use_crtsh=False, use_dns_wordlist=True, extra_hosts=["x.example.com"])

    async def go():
        last = None
        async for ev in scanner.scan_stream(opts):
            last = ev
        return last

    res = run(go())
    assert calls["labels"] is None
    assert calls["hosts"][:3] == ["example.com", "x.example.com", "ai.example.com"]
    assert res.hosts_discovered == ["example.com", "x.example.com", "ai.example.com"]


def test_sinkhole_ip_ignored():
    assert wordlist._is_sinkhole("198.18.0.1") and not wordlist._is_sinkhole("93.184.215.14")


def test_nested_under_live_parent():
    live = {"cs.example.edu", "jupyter.cs.example.edu", "librechat.cs.example.edu", "ai.example.edu"}
    hits = run(wordlist.discover("example.edu", resolver=fake(live)))
    assert hits == ["ai.example.edu", "jupyter.cs.example.edu", "librechat.cs.example.edu"]


def test_nested_skips_wildcard_parent():
    async def r(n):
        return n == "dev.example.com" or n.endswith(".dev.example.com")
    assert run(wordlist.discover("example.com", resolver=r)) == []


def test_nested_off_for_custom_labels():
    live = {"cs.example.edu", "jupyter.cs.example.edu"}
    assert run(wordlist.discover("example.edu", ["ai"], resolver=fake(live))) == []
    assert run(wordlist.discover("example.edu", ["ai"], resolver=fake(live), nested=True)) == ["jupyter.cs.example.edu"]


def test_nested_dedupes_with_single_level():
    # "ai" is both a core label and a parent; ai.example.com must appear once.
    live = {"ai.example.com", "chat.ai.example.com"}
    assert run(wordlist.discover("example.com", resolver=fake(live))) == ["ai.example.com", "chat.ai.example.com"]


def test_default_ports_cover_product_defaults():
    ports = ScanOptions(domain="example.com").ports
    for p in (3000, 3080, 4000, 5000, 5678, 8888, 80, 443, 7860, 8501, 11434):
        assert p in ports
    assert len(ports) == len(set(ports))


def test_wildcard_root_returns_nothing():
    async def everything(n):
        return True
    assert run(wordlist.discover("example.com", resolver=everything)) == []
    assert run(wordlist.discover("example.com", ["ai"], resolver=everything)) == []


def test_nested_lookup_cap():
    seen = []

    async def r(n):
        seen.append(n)
        return n.count(".") == 2 and not n.startswith(wordlist._WILDCARD_PROBE)  # parents live, no wildcard
    run(wordlist.discover("example.com", resolver=r, max_nested=5))
    nested = [n for n in seen if n.count(".") == 3 and not n.startswith(wordlist._WILDCARD_PROBE)]
    assert len(nested) == 5


def test_nested_parents_researcher_list():
    assert set(wordlist.NESTED_PARENTS) == {
        "dev", "staging", "test", "qa", "int", "internal", "lab", "labs", "research", "hpc",
        "cs", "data", "apps", "ml", "ai"}
    assert len(wordlist.NESTED_PARENTS) * len(wordlist.NESTED_LABELS) <= 300


def test_scanner_passes_nested_flag(monkeypatch):
    calls = {}

    async def fake_discover(root, labels=None, **kw):
        calls.update(kw)
        return []

    async def fake_probe(hosts, *a, **kw):
        return []

    monkeypatch.setattr(wordlist, "discover", fake_discover)
    monkeypatch.setattr(scanner.http_probe, "probe_all", fake_probe, raising=False)

    async def go(opts):
        async for _ in scanner.scan_stream(opts):
            pass

    run(go(ScanOptions(domain="example.com", use_crtsh=False, use_dns_wordlist=True)))
    assert calls["nested"] is True
    run(go(ScanOptions(domain="example.com", use_crtsh=False, use_dns_wordlist=True, use_nested_wordlist=False)))
    assert calls["nested"] is False
