"""Escaped HTML for the Streamlit Findings table (no streamlit import)."""

from __future__ import annotations

from urllib.parse import urlparse

from ..models import Finding
from .html import _e

SEVERITY_COLORS = {
    "critical": "#c62828",
    "high": "#ef6c00",
    "medium": "#f9a825",
    "low": "#1565c0",
    "info": "#757575",
}

_BADGE = "padding:2px 8px;border-radius:4px;font-size:0.85em;"


def safe_href(url: object) -> str | None:
    """Escaped URL if scheme is http/https, else None."""
    s = str(url or "").strip()
    try:
        scheme = urlparse(s).scheme.lower()
    except ValueError:
        return None
    if scheme in ("http", "https") and "://" in s:
        return _e(s)
    return None


def severity_badge(sev: str) -> str:
    color = SEVERITY_COLORS.get(str(sev), "#757575")
    return f'<span style="background:{color};color:white;{_BADGE}">{_e(sev)}</span>'


def evidence_badge(ev: str) -> str:
    return f'<span style="background:#eceff1;color:#37474f;{_BADGE}">{_e(ev)}</span>'


def _url_cell(url: object) -> str:
    href = safe_href(url)
    if href:
        return f'<a href="{href}" rel="noopener noreferrer" target="_blank">{_e(url)}</a>'
    return _e(url)


def finding_row_html(f: Finding) -> str:
    return (
        "<tr>"
        f"<td>{severity_badge(f.severity.value)}</td>"
        f"<td>{evidence_badge(f.evidence.value)}</td>"
        f"<td>{_e(f.title)}</td>"
        f"<td>{_e(f.host)}</td>"
        f"<td>{_e(f.owasp_llm) or '—'}</td>"
        f"<td>{_e(f.detail)}</td>"
        f"<td><code>{_e(f.snippet)}</code></td>"
        f"<td>{_url_cell(f.url)}</td>"
        "</tr>"
    )
