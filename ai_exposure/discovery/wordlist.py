"""AI DNS wordlist discovery: resolve L.{root} (A/AAAA) for AI-ish labels; keep only hits.

Core mode also tries nested names: for parent labels that resolve (dev, staging, cs, research, ...)
and are not wildcard DNS, resolve N.parent.{root} for a short AI label set (e.g. jupyter.cs.example.edu).
"""
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterable

CORE_LABELS: tuple[str, ...] = (
    "ai", "api", "llm", "gpt", "chat", "chatbot", "assistant", "bot", "genai", "ml", "nlp",
    "openai", "anthropic", "claude", "huggingface", "hf", "ollama", "gradio", "streamlit",
    "jupyter", "notebook", "mlflow", "langflow", "flowise", "langchain", "vector", "embeddings",
    "rag", "inference", "llm-api", "ai-api", "gpt-api", "openai-api", "chat-api", "staging-ai",
    "dev-ai", "test-ai", "internal-ai", "labs", "sandbox",
    # Product / AI-infra names (Researcher list, 2026-12-02); dupes of earlier labels removed.
    "n8n", "dify", "librechat", "langfuse", "openwebui", "owui", "lobechat", "jupyterhub", "jupyterlab",
    "hub", "notebooks", "mcp", "agent", "agents", "ragflow", "comfyui", "tgi", "llama", "chatgpt",
    "chatui", "gateway", "ai-gateway", "automation", "workflow", "qdrant", "chroma", "weaviate",
    "milvus", "langsmith", "helicone", "litellm-proxy",
)

# Parents probed for nested names (N.parent.root). Only parents that resolve and are not wildcards are expanded.
NESTED_PARENTS: tuple[str, ...] = (
    "dev", "staging", "test", "qa", "int", "internal", "lab", "labs", "research", "hpc",
    "cs", "data", "apps", "ml", "ai",
)

# Hard cap on nested lookups per scan (parents x labels), so big domains don't explode.
MAX_NESTED_LOOKUPS = 300

# Short label set tried under each live parent.
NESTED_LABELS: tuple[str, ...] = (
    "ai", "llm", "chat", "gpt", "jupyter", "jupyterhub", "notebook", "ollama", "gradio",
    "mlflow", "n8n", "dify", "librechat", "langfuse", "litellm", "webui", "open-webui",
)

_WILDCARD_PROBE = "zz-wildcard-check-7f3a"

EXPAND_LABELS: tuple[str, ...] = (
    "bedrock", "vertex", "azure-openai", "copilot", "perplexity", "cohere", "replicate", "together",
    "fireworks", "vllm", "textgen", "webui", "open-webui", "anythingllm", "privategpt", "localai",
    "litellm", "phoenix", "wandb", "labelstudio", "airflow", "kubeflow", "seldon", "triton", "torchserve",
)

# Lab-only (Domain = ai-test.<root>). Never used by default; opt in via ScanOptions.wordlist_labels.
LAB_LABELS: tuple[str, ...] = (
    "clean", "keys", "gradio", "streamlit", "jupyter", "api", "openai-js", "anthropic-js", "hf-js",
    "widgets-intercom", "widgets-drift", "widgets-zendesk", "widgets-ada",
)

PUBLIC_NAMESERVERS: list[str] = ["1.1.1.1", "8.8.8.8"]

# Resolver: async fn(fqdn) -> bool (resolves to A or AAAA).
Resolver = Callable[[str], Awaitable[bool]]


def _is_sinkhole(ip: str) -> bool:
    """198.18.0.0/15 is benchmark space; some sandboxes fake-resolve everything there."""
    import ipaddress
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network("198.18.0.0/15")
    except ValueError:
        return False


def make_dns_resolver(nameservers: list[str] | None = None, timeout: float = 3.0) -> Resolver:
    import dns.asyncresolver
    import dns.exception
    import dns.resolver

    r = dns.asyncresolver.Resolver(configure=False)
    r.nameservers = list(nameservers or PUBLIC_NAMESERVERS)  # avoid box/sinkhole DNS (198.18.0.1)
    r.lifetime = timeout

    async def resolve(fqdn: str) -> bool:
        for rtype in ("A", "AAAA"):
            try:
                ans = await r.resolve(fqdn, rtype)
                if any(not _is_sinkhole(a.to_text()) for a in ans):
                    return True
            except dns.resolver.NXDOMAIN:
                return False
            except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
                continue
        return False

    return resolve


def candidates(root: str, labels: Iterable[str]) -> list[str]:
    root = root.lower().strip(".")
    out, seen = [], set()
    for lab in labels:
        lab = str(lab).strip().lower().strip(".")
        if lab and lab not in seen:
            seen.add(lab)
            out.append(f"{lab}.{root}")
    return out


def nested_candidates(root: str, parents: Iterable[str], labels: Iterable[str] = NESTED_LABELS) -> list[str]:
    """N.parent.root for each live parent FQDN-label; parent order, then label order."""
    out: list[str] = []
    for par in parents:
        out.extend(candidates(f"{str(par).strip('.').lower()}.{root.lower().strip('.')}", labels))
    return out


async def discover(
    root: str,
    labels: Iterable[str] | None = None,
    resolver: Resolver | None = None,
    concurrency: int = 20,
    timeout: float = 3.0,
    nested: bool | None = None,
    max_nested: int = MAX_NESTED_LOOKUPS,
) -> list[str]:
    """Return FQDNs that resolve to A/AAAA: single-label hits (label order), then nested hits.

    nested defaults to True only in core mode (labels is None); custom/lab label lists stay single-level.
    """
    use_nested = (labels is None) if nested is None else nested
    root = root.lower().strip(".")
    names = candidates(root, CORE_LABELS if labels is None else labels)
    resolve = resolver or make_dns_resolver(timeout=timeout)
    sem = asyncio.Semaphore(max(1, concurrency))

    async def one(n: str) -> bool:
        async with sem:
            try:
                return await resolve(n)
            except Exception:
                return False

    async def many(ns: list[str]) -> list[str]:
        res = await asyncio.gather(*(one(n) for n in ns))
        return [n for n, ok in zip(ns, res) if ok]

    # Wildcard root: every guessed name would "resolve", so wordlist hits are meaningless.
    if await one(f"{_WILDCARD_PROBE}.{root}"):
        return []

    out = await many(names)
    if not use_nested:
        return out

    parent_names = candidates(root, NESTED_PARENTS)
    live = await many(parent_names)
    if not live:
        return out
    # Skip wildcard parents: if a random label resolves, every N.parent would "hit".
    wild = await many([f"{_WILDCARD_PROBE}.{p}" for p in live])
    wild_parents = {w.split(".", 1)[1] for w in wild}
    labels_live = [p[: -len(root) - 1] for p in live if p not in wild_parents]
    seen = set(out)
    for n in await many(nested_candidates(root, labels_live)[: max(0, max_nested)]):
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out
