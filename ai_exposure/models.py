from __future__ import annotations
from datetime import datetime
from enum import Enum
from typing import Literal
from pydantic import BaseModel, Field


class Evidence(str, Enum):
    confirmed = "confirmed"
    probable = "probable"
    heuristic = "heuristic"


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


DEFAULT_PORTS: tuple[int, ...] = (
    80, 443, 3000, 3080, 4000, 5000, 5678, 7860, 8000, 8080, 8501, 8888, 11434,
)


class ScanOptions(BaseModel):
    domain: str
    use_crtsh: bool = True
    max_hosts: int = 200
    extra_hosts: list[str] = Field(default_factory=list)
    use_dns_wordlist: bool = False
    wordlist_labels: list[str] | None = None  # None = core AI labels
    use_nested_wordlist: bool = True  # core mode only: {label}.{parent}.{root} under live, non-wildcard parents
    concurrency: int = 20
    timeout_seconds: float = 8.0
    # Product defaults: Open WebUI/Langfuse 3000, LibreChat 3080, LiteLLM 4000, MLflow 5000, n8n 5678,
    # Gradio/Langflow 7860, Jupyter 8888, Ollama 11434, Streamlit 8501.
    ports: list[int] = Field(default_factory=lambda: list(DEFAULT_PORTS))
    replay_dir: str | None = None
    enabled_detectors: list[str] | None = None


class ProbeResult(BaseModel):
    host: str
    port: int
    scheme: str
    path: str
    status: int | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    error: str | None = None

    @property
    def url(self) -> str:
        default = (self.scheme == "https" and self.port == 443) or (self.scheme == "http" and self.port == 80)
        hostport = self.host if default else f"{self.host}:{self.port}"
        return f"{self.scheme}://{hostport}{self.path}"


class Finding(BaseModel):
    detector: str
    title: str
    host: str
    url: str
    severity: Severity
    evidence: Evidence
    owasp_llm: str | None = None
    detail: str = ""
    snippet: str = ""


class ScanResult(BaseModel):
    domain: str
    hosts_discovered: list[str] = Field(default_factory=list)
    hosts_alive: list[str] = Field(default_factory=list)
    urls_probed: int = 0  # len(probes): every URL/linked-JS fetch attempted, incl. failures/errors
    findings: list[Finding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    started_at: datetime
    finished_at: datetime | None = None


class ProgressEvent(BaseModel):
    stage: Literal["discovery", "probe", "detect", "report"]
    message: str
    done: int = 0
    total: int = 0
