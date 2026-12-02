"""LibreChat / Dify / Langfuse passive fingerprints (signals per upstream source, 2026-12-02)."""
import json

from ai_exposure.detectors.exposed_endpoints import ExposedEndpointsDetector
from ai_exposure.models import ProbeResult, Severity


def probe(path, payload, status=200):
    body = payload if isinstance(payload, str) else json.dumps(payload)
    return ProbeResult.model_validate({
        "host": "np.example.com", "port": 3080, "scheme": "http", "path": path, "status": status,
        "headers": {"content-type": "application/json"}, "body": body,
    })


def run(path, payload, status=200):
    return ExposedEndpointsDetector().analyze(probe(path, payload, status))


def test_paths_registered():
    for p in ("/api/config", "/console/api/setup", "/api/public/health"):
        assert p in ExposedEndpointsDetector.extra_paths


LC = {"appTitle": "LibreChat", "serverDomain": "http://localhost:3080", "socialLogins": [],
      "registrationEnabled": False}


def test_librechat_config():
    f = run("/api/config", LC)
    assert [x.title for x in f] == ["Exposed LibreChat"] and f[0].severity == Severity.medium


def test_librechat_open_registration_is_high_and_rebrand_ok():
    f = run("/api/config", {**LC, "appTitle": "Campus Chat", "registrationEnabled": True})
    assert f[0].severity == Severity.high and "Campus Chat" in f[0].detail


def test_librechat_not_open_webui_and_fp():
    assert [x.title for x in run("/api/config", {"name": "Open WebUI", "version": "0.5"})] == ["Exposed Open WebUI"]
    assert run("/api/config", {"serverDomain": "x"}) == []
    assert run("/api/config", {"theme": "dark"}) == []


def test_librechat_root_html():
    html = "<html><head><title>LibreChat</title></head><body></body></html>"
    assert [x.title for x in run("/", html)] == ["Exposed LibreChat UI"]
    assert run("/", "<title>My chat</title>") == []


def test_dify_unclaimed_is_critical():
    f = run("/console/api/setup", {"step": "not_started", "setup_at": None})
    assert [x.title for x in f] == ["Unclaimed Dify install"] and f[0].severity == Severity.critical


def test_dify_finished_and_fp():
    f = run("/console/api/setup", {"step": "finished", "setup_at": "2026-01-01T00:00:00"})
    assert [x.title for x in f] == ["Exposed Dify console"] and f[0].severity == Severity.medium
    assert run("/console/api/setup", {"step": "other"}) == []
    assert run("/console/api/setup", {"step": "not_started"}, status=401) == []


def test_langfuse_health():
    f = run("/api/public/health", {"status": "OK", "version": "3.40.0"})
    assert [x.title for x in f] == ["Exposed Langfuse"] and "3.40.0" in f[0].detail
    assert run("/api/public/health", {"status": "OK"}) == []
    assert run("/other/health", {"status": "OK", "version": "1"}) == []
