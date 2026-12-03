"""Run a host's active-scan engines in series, each handed the findings of those before it.

Each engine is a folder holding its run.py; the engines themselves are baked into the image (see
../Dockerfile). Input is the environment (see `main`); output is one directory per engine under output/
plus output/pipeline.json, rewritten after every engine so a cut-short run still says what it did.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import harness
import issues
import ledger

HERE = Path(__file__).resolve().parent
WORK = HERE.parent
OUTPUT = WORK / "output"
HANDOFF = WORK / "handoff" / "prior-findings.json"
LLM_API_BASE = "https://openrouter.ai/api/v1"

# Strix's agent loop is where the money goes (up to ~$6 of a $10 scan measured); RAPTOR and
# Xalgorix spend cents at real prices.
ENGINE_WEIGHT = {"strix": 3, "raptor": 1, "xalgorix": 1}
# Engines check their cap between calls, so the call in flight can carry one past it.
OVERSHOOT_MARGIN = 0.02
# RAPTOR's `--rank` crawl alone spends ~400 calls on 75 pages; below this the handoff's seeded
# parameters reach fuzzing with no calls left.
RAPTOR_MAX_CALLS = 1500
# The tool-call cap bounds traffic to the target.
XALGORIX_MAX_ITERATIONS = 1000
XALGORIX_MAX_TOOL_CALLS = 2000


def engine_environment(engine: str, seconds: int) -> dict[str, str]:
    # Short of this script's own timeout on run.py, so its gates still run once the engine is stopped.
    wall = max(60, seconds - 90)
    if engine == "strix":
        return {"MODE": "quick", "WALL_TIMEOUT": str(wall)}
    if engine == "raptor":
        return {
            "MAX_CALLS": str(RAPTOR_MAX_CALLS),
            # A ranked crawl plus fuzzing takes ~60 min before a seeded parameter is fuzzed.
            "MAX_SECONDS": str(min(6500, wall)),
        }
    wall = min(6600, wall)
    return {
        "MAX_ITERATIONS": str(XALGORIX_MAX_ITERATIONS),
        "WALL_TIMEOUT": str(wall),
        "MAX_TOOL_CALLS": str(XALGORIX_MAX_TOOL_CALLS),
        "MAX_DURATION": str(max(60, wall - 100)),
    }


def model_price(model: str) -> tuple[float, float] | None:
    """The model's dearest provider's input and output USD per million tokens, so a cap sized on
    them holds whichever provider OpenRouter routes a call to."""
    try:
        with urllib.request.urlopen(
            f"{LLM_API_BASE}/models/{model}/endpoints", timeout=30
        ) as reply:
            endpoints = json.loads(reply.read())["data"]["endpoints"]
        prices = [
            (float(e["pricing"]["prompt"]), float(e["pricing"]["completion"])) for e in endpoints
        ]
    except OSError, ValueError, KeyError, TypeError:
        return None
    if not prices:
        return None
    return max(price[0] for price in prices) * 1e6, max(price[1] for price in prices) * 1e6


def engine_budget(total: float, spent: float, remaining: list[str]) -> float:
    """The next engine's weighted share of what is left, so what one leaves passes to the next."""
    left = max(0.0, total * (1 - OVERSHOOT_MARGIN) - spent)
    return left * ENGINE_WEIGHT[remaining[0]] / sum(ENGINE_WEIGHT[engine] for engine in remaining)


def provider_routing() -> dict[str, Any] | None:
    """OpenRouter's `provider` request field for PROVIDER (a slug, pinned with no fallback) and
    LLM_ZDR; None when neither is set, so request bodies stay as they are."""
    routing: dict[str, Any] = {}
    if slug := os.environ.get("PROVIDER"):
        routing |= {"only": [slug], "allow_fallbacks": False}
    if os.environ.get("LLM_ZDR") == "1":
        routing["zdr"] = True
    return routing or None


def model_refusal(model: str, provider: dict[str, Any] | None) -> str | None:
    """Why OpenRouter will not serve the model, asked once up front, through the same provider
    routing the engines use: Xalgorix would otherwise retry a refused model until its whole clock
    ran out."""
    body: dict[str, Any] = {
        "model": model,
        "max_tokens": 1,
        "messages": [{"role": "user", "content": "ping"}],
    }
    if provider:
        body["provider"] = provider
    request = urllib.request.Request(
        f"{LLM_API_BASE}/chat/completions",
        data=json.dumps(body).encode(),
        headers={
            "Authorization": f"Bearer {os.environ['OPENROUTER']}",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            reply = json.loads(response.read())
    except urllib.error.HTTPError as error:
        return f"OpenRouter rejected the model (HTTP {error.code})"
    except OSError, ValueError:
        return "OpenRouter is unreachable"
    return (
        None
        if isinstance(reply, dict) and reply.get("choices")
        else "OpenRouter rejected the model"
    )


def main() -> int:
    target = os.environ["HOST"]
    model = os.environ["MODEL"]
    order = os.environ["ORDER"].split()
    seconds = int(os.environ["ENGINE_TIMEOUT_SECONDS"])
    total = float(os.environ["BUDGET_USD"])

    OUTPUT.mkdir(parents=True, exist_ok=True)
    HANDOFF.parent.mkdir(parents=True, exist_ok=True)
    HANDOFF.unlink(missing_ok=True)
    handoff = ledger.Ledger(target=target)
    summary: dict[str, Any] = {
        "schema_version": 1,
        "target": target,
        "model": model,
        "order": order,
        "engines": [],
    }
    stages = 0
    spent = 0.0
    price = model_price(model)
    provider = provider_routing()
    refused = model_refusal(model, provider) or (
        None if price else "OpenRouter lists no price for the model"
    )
    if refused or not price:
        summary["engines"] = [
            {"engine": engine, "status": "failed", "error": refused} for engine in order
        ]
        harness.write_json(OUTPUT / "pipeline.json", summary)
        return 1

    for index, engine in enumerate(order):
        directory = OUTPUT / engine
        directory.mkdir(parents=True, exist_ok=True)
        budget = engine_budget(total, spent, order[index:])
        record: dict[str, Any] = {"engine": engine, "budget_usd": round(budget, 6)}
        summary["engines"].append(record)

        environment = {
            **os.environ,
            "LLM_API_BASE": LLM_API_BASE,
            "OUTPUT": str(directory),
            "PRIOR": str(HANDOFF) if stages else "",
            "BUDGET_USD": f"{budget:.6f}",
            "PRICE_INPUT_PER_MTOK": str(price[0]),
            "PRICE_OUTPUT_PER_MTOK": str(price[1]),
            **engine_environment(engine, seconds),
        }
        if provider:
            environment["OPENROUTER_PROVIDER"] = json.dumps(provider, separators=(",", ":"))
        print(f"[pipeline] {engine}: start", flush=True)
        started = time.monotonic()
        # 124 when it ran out of time.
        exit_code = subprocess.run(
            [
                "timeout",
                "--signal=INT",
                "--kill-after=60s",
                f"{seconds}s",
                sys.executable,
                str(HERE / engine / "run.py"),
            ],
            cwd=WORK,
            env=environment,
            check=False,
        ).returncode
        record["seconds"] = round(time.monotonic() - started)
        record["exit_code"] = exit_code
        # An engine that reports no spend is charged its whole share.
        record["spent_usd"] = harness.load_json(directory / "spent-usd.json")
        spent += budget if record["spent_usd"] is None else record["spent_usd"]

        artifact = directory / "findings.json"
        if exit_code == 0 and artifact.is_file():
            # Completed means its findings are in the ledger, the run's one result.
            try:
                found = ledger.read_findings(artifact)
            except ValueError as error:
                record.update(status="failed", error=f"handoff failed: {str(error)[-2000:]}")
            else:
                record["status"] = "completed"
                stages += 1
                handoff.add(engine, stages, found)
                handoff.write(HANDOFF)
                # Rewritten per engine, so a run cut short still leaves what it found.
                issues.write(handoff.hypotheses, OUTPUT / "issues.json")
        else:
            record["status"] = "failed"
            record["error"] = (
                f"timed out after {seconds}s"
                if exit_code == 124
                else f"exited {exit_code}"
                if exit_code
                else "no findings artifact"
            )
        print(f"[pipeline] {engine}: {record['status']}", flush=True)
        harness.write_json(OUTPUT / "pipeline.json", summary)

    completed = any(record["status"] == "completed" for record in summary["engines"])
    return 0 if completed else 1


if __name__ == "__main__":
    raise SystemExit(main())
