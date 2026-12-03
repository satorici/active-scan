"""What RAPTOR's scanner CLI has no flag for, set on its internals before run.py runs the CLI.

Each function stands in for one flag our RAPTOR fork could grow; once it has it, the function goes.
"""

from __future__ import annotations

import json
import os
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

REPO = Path("/opt/raptor-active-scan")
# The model sometimes degenerates into endless repetition on RAPTOR's ranking prompts. The
# request timeout is per read, so a stream that keeps producing tokens is never cut by it;
# uncapped, one such call ran ~550 s per attempt.
MAX_RESPONSE_TOKENS = 8192
LLM_REQUEST_TIMEOUT_SECONDS = 180
# Context and output limits. Unknown routes fail closed rather than inherit RAPTOR's defaults.
# Each is the smallest across the model's OpenRouter endpoints, so it holds wherever a call routes.
MODEL_LIMITS = {
    "z-ai/glm-5.3-flash": {"max_context": 1_048_575, "max_output": 131_072, "rpm": 500},
    "amazon/ergo-1.0": {"max_context": 262_144, "max_output": 32_768, "rpm": 500},
    "moonshotai/kimi-k3.1-pro": {"max_context": 1_048_576, "max_output": 128_000, "rpm": 500},
}
# The share of MAX_SECONDS the scan's own HTTP may use. RAPTOR's max_seconds_per_scan only gates
# LLM calls, and an interrupted scan saves nothing; the rest is left to write the report.
HTTP_DEADLINE_SHARE = 0.85


def install(
    model: str,
    host: str,
    max_seconds: int,
    max_calls: int,
    prior: tuple[str, list[str]] | None,
) -> tuple[Any, dict[str, bool]]:
    """Every patch, the pinned client first: the others wrap it or need RAPTOR on the path.
    Returns the client and whether the HTTP deadline was reached, for the run's stats."""
    if provider := os.environ.get("OPENROUTER_PROVIDER"):
        add_provider_routing(json.loads(provider))
    client = pin_client(model, max_seconds, max_calls)
    if prior is not None:
        add_prompt_suffix(client, prior[0])
        add_seed_urls(prior[1])
    admit_target(host)
    allow_offsite_root_redirect()
    return client, add_http_deadline(max_seconds)


def pin_client(model: str, max_seconds: int, max_calls: int) -> Any:
    """For --model, --api-base, --price-*, --max-llm-cost, --max-llm-calls and --max-seconds:
    the one OpenRouter client every part of the scanner gets from RAPTOR's factory."""
    # A response replayed from RAPTOR's cache would understate latency.
    os.environ["RAPTOR_LLM_CACHE"] = "off"
    os.environ["RAPTOR_DIR"] = str(REPO)
    if str(REPO) not in sys.path:
        sys.path.insert(0, str(REPO))
    from core.llm import factory, model_data
    from core.llm.config import LLMConfig, ModelConfig

    limits = MODEL_LIMITS[model]
    model_data.MODEL_LIMITS[model] = dict(limits)
    # RAPTOR prices per 1K tokens.
    costs = {
        "input": float(os.environ["PRICE_INPUT_PER_MTOK"]) / 1000,
        "output": float(os.environ["PRICE_OUTPUT_PER_MTOK"]) / 1000,
    }
    model_data.MODEL_COSTS[model] = costs
    config = LLMConfig(
        primary_model=ModelConfig(
            provider="openrouter",
            model_name=model,
            api_key=os.environ["OPENROUTER"],
            api_base=os.environ["LLM_API_BASE"],
            max_tokens=min(limits["max_output"], MAX_RESPONSE_TOKENS),
            max_context=limits["max_context"],
            timeout=LLM_REQUEST_TIMEOUT_SECONDS,
            temperature=0.0,
            cost_per_1k_tokens=costs["output"],
        ),
        fallback_models=[],
        enable_fallback=False,
        enable_caching=False,
        max_cost_per_scan=float(os.environ["BUDGET_USD"]),
        max_seconds_per_scan=max_seconds,
        max_calls_per_scan=max_calls,
        scorecard_enabled=False,
    )
    # LLMConfig seeds fast-tier specialized models that would call OpenAI instead of OpenRouter.
    config.specialized_models.clear()
    client = factory.get_client(config)
    if client is None:
        raise RuntimeError("RAPTOR could not construct the pinned OpenRouter client")
    factory.get_client = lambda *unused_args, **unused_kwargs: client
    return client


def add_provider_routing(provider: dict[str, Any]) -> None:
    """For --provider and --zdr: OpenRouter's `provider` field on every chat completion. Patched
    on the SDK class, so it covers direct calls and instructor's wrapped client alike."""
    from openai.resources.chat.completions import Completions

    original = Completions.create

    def create(self: Any, *args: Any, **kwargs: Any) -> Any:
        extra_body = {"provider": provider, **(kwargs.get("extra_body") or {})}
        return original(self, *args, **{**kwargs, "extra_body": extra_body})

    Completions.create = create


def add_prompt_suffix(client: Any, suffix: str) -> None:
    """For --prompt-suffix-file: the prior findings, appended to every structured analysis prompt."""
    original = client.generate_structured

    def generate_structured(prompt: str, *args: Any, **kwargs: Any) -> Any:
        return original(prompt + suffix, *args, **kwargs)

    client.generate_structured = generate_structured


def add_seed_urls(prior_seeds: Sequence[str]) -> None:
    """For --seed-url: crawl the prior's endpoints and fuzz their query parameters as if RAPTOR
    found them. Its crawler learns parameters only from HTML links and forms, so a JSON API
    behind a SPA yields none, and fuzzing has nothing to work on without these."""
    from packages.web.crawler import WebCrawler

    original = WebCrawler.crawl

    # The scanner passes `seeds` by keyword, so the wrapper must keep that parameter name.
    def crawl(self: Any, start_url: str, seeds: list[str] | None = None) -> dict:
        for url in prior_seeds:
            try:
                in_scope = self.client._is_in_scope(url)
            except Exception:  # noqa: BLE001 - a seed RAPTOR cannot judge is out of scope
                in_scope = False
            if in_scope:
                for name, _value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
                    if name:
                        self._record_parameter(name, url)
        return original(self, start_url, seeds=[*prior_seeds, *(seeds or [])])

    WebCrawler.crawl = crawl


def admit_target(host: str) -> None:
    """The pinned client points this whole process at RAPTOR's LLM-only egress proxy, so the
    target must be admitted through it the way RAPTOR admits remote SAGE hosts."""
    from core.sandbox.proxy import get_proxy

    get_proxy([urlsplit(host).hostname])


def allow_offsite_root_redirect() -> None:
    """For --allow-offsite-root-redirect: a target whose / redirects off-origin is still scanned
    on its own origin, where RAPTOR's preflight would end the scan. The redirect is never followed."""
    from packages.web.client import ScopeRedirectBlockedError, WebClient

    original = WebClient.get

    def get(
        self: Any,
        path: str,
        params: dict | None = None,
        headers: dict | None = None,
        allow_redirects: bool = True,
    ) -> Any:
        try:
            return original(self, path, params, headers, allow_redirects)
        except ScopeRedirectBlockedError as exc:
            if not allow_redirects or (path or "/") != "/":
                raise
            print(f"[scan] / redirects outside the scope to {exc.next_url}; scanning the rest")
            return original(self, path, params, headers, False)

    WebClient.get = get


def add_http_deadline(max_seconds: float) -> dict[str, bool]:
    """For --http-deadline: every scan request fails fast once it passes, so RAPTOR finishes its
    phases at once and saves what it found; a refused request reads as degraded coverage."""
    import requests
    from packages.web.client import WebClient

    deadline = time.monotonic() + max_seconds * HTTP_DEADLINE_SHARE
    state = {"reached": False}
    original = WebClient._send_scoped_request

    def send(self: Any, method: str, url: str, *args: Any, **kwargs: Any) -> Any:
        if time.monotonic() >= deadline:
            if not state["reached"]:
                state["reached"] = True
                print("[scan] time budget reached; finishing with partial coverage")
            raise requests.exceptions.ConnectionError("scan time budget reached")
        return original(self, method, url, *args, **kwargs)

    WebClient._send_scoped_request = send
    return state
