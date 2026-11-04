from ai_exposure.models import Evidence, Finding, Severity
from ai_exposure.reporting.findings_table import finding_row_html, safe_href


def _f(**kw):
    base = dict(detector="d", title="t", host="h", url="https://ex.com/a",
                severity=Severity("high"), evidence=Evidence(list(Evidence)[0].value))
    base.update(kw)
    return Finding(**base)


def test_xss_escaped():
    p = "<script>alert(1)</script>"
    html = finding_row_html(_f(title=p, snippet=p, detail=p, host=p, owasp_llm=p,
                               url="https://x.com/" + p))
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_javascript_url_no_href():
    html = finding_row_html(_f(url="javascript:alert(1)"))
    assert "href" not in html
    assert safe_href("javascript:alert(1)") is None
    assert safe_href("data:text/html,x") is None
    assert safe_href(" JaVaScRiPt:alert(1)") is None


def test_https_kept_as_link():
    html = finding_row_html(_f(url="https://ex.com/a?b=1&c=2"))
    assert '<a href="https://ex.com/a?b=1&amp;c=2"' in html
    assert safe_href("http://ex.com") == "http://ex.com"
