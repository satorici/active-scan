"""Run Strix against one host and gate what it reports.

pipeline.py passes every input through the environment; TEMPERATURE and PRIOR may be empty.
"""

from __future__ import annotations

import collections
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import harness
import ledger

WORKSPACE_PRIOR = Path("/workspace/prior-findings.json")
# Satori runs each step with its own PATH, not the image's; the image put strix in /app/.venv.
TOOL_PATHS = (
    "/app/.venv/bin",
    "/home/pentester/.npm-global/bin",
    "/home/pentester/go/bin",
    "/home/pentester/.local/bin",
)
RUNS = Path("strix_runs")


def progress(run: Path) -> None:
    """A minute-by-minute pulse from the run record Strix rewrites as it goes."""
    record = harness.load_json(run)
    if not record:  # caught mid-rewrite
        return
    tool_calls = record.get("tool_calls", [])
    pulse = {
        "status": record["status"],
        "scan_completed": (record.get("scan_results") or {}).get("scan_completed", False),
        "llm_requests": len(record.get("llm_requests", [])),
        "tool_calls": len(tool_calls),
        "last_tool": tool_calls[-1]["tool"] if tool_calls else None,
        "cost_usd": record["llm_usage"].get("cost"),
    }
    stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"[progress] {stamp} {json.dumps(pulse, separators=(',', ':'))}")


def run_strix(command: list[str], environment: dict[str, str], log: Path) -> int:
    """Strix writes its own log; it is echoed as it grows, since the run step shows only stdout."""
    with log.open("wb") as sink, log.open("rb") as tail:
        # Its own session, so the step's signals reach the gates here rather than the agent.
        process = subprocess.Popen(
            command,
            env=environment,
            stdout=sink,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        ticks = 0
        while process.poll() is None:
            time.sleep(3)
            sys.stdout.buffer.write(tail.read())
            sys.stdout.buffer.flush()
            ticks += 1
            if ticks % 20 == 0:
                live = next(RUNS.rglob("run.json"), None) if RUNS.is_dir() else None
                if live:
                    progress(live)
        sys.stdout.buffer.write(tail.read())
        sys.stdout.buffer.flush()
        return process.returncode


def completed(run: dict[str, Any]) -> bool:
    """Whether run.json proves a completed, substantive scan."""
    return (
        run["status"] == "completed"
        and (run.get("scan_results") or {}).get("scan_completed") is True
        and bool(run.get("llm_requests"))
        and bool(run.get("tool_calls"))
    )


def agent_flags(agents: dict[str, Any]) -> dict[str, Any]:
    statuses = agents.get("statuses", {})
    errors = agents.get("errors", {})
    children = [child for child, parent in agents.get("parent_of", {}).items() if parent]
    counted = collections.Counter(statuses.get(child, "missing") for child in children)
    return {
        "budget_stopped": agents.get("budget_stopped", False),
        "reserve_stopped": agents.get("reserve_stopped", False),
        "children": dict(sorted(counted.items())),
        "children_errored": sum(1 for child in children if errors.get(child) is not None),
    }


def clean_metrics(run: dict[str, Any], flags: dict[str, Any], deadline: bool) -> dict[str, Any]:
    """A zero-finding run is clean only if it did enough work to have found something."""
    usage = run["llm_usage"]
    subagent_peak = max(
        (
            agent.get("requests", 0)
            for agent in usage.get("agents", [])
            if agent.get("agent_name") not in {"Root Agent", "dedupe"}
        ),
        default=0,
    )
    requests = usage.get("requests", len(run.get("llm_requests", [])))
    exec_calls = sum(1 for call in run.get("tool_calls", []) if call["tool"] == "exec_command")
    children = flags["children"]
    reasons = [
        reason
        for reason, failed in (
            ("deadline_reached", deadline),
            ("too_few_requests", requests < 100),
            ("too_few_shell_calls", exec_calls < 10),
            ("subagent_turn_critical_band", subagent_peak >= 475),
            (
                "budget_stop_or_reserve_flag",
                bool(flags["budget_stopped"] or flags["reserve_stopped"]),
            ),
            (
                "child_crashed_or_failed",
                children.get("crashed", 0) + children.get("failed", 0) + flags["children_errored"]
                > 0,
            ),
            (
                "child_still_active",
                children.get("running", 0)
                + children.get("waiting", 0)
                + children.get("budget_paused", 0)
                > 0,
            ),
        )
        if failed
    ]
    return {
        "verdict": "inconclusive_clean" if reasons else "credible_clean",
        "findings": 0,
        "total_requests": requests,
        "subagent_peak_requests": subagent_peak,
        "exec_calls": exec_calls,
        "cost_usd": usage.get("cost"),
        "flags": flags,
        "reasons": reasons,
    }


def to_findings(vulnerabilities: list[Any]) -> list[ledger.Finding]:
    return [
        ledger.Finding.model_validate(
            {
                "title": row.get("title"),
                "severity": row.get("severity"),
                "location": ledger.location(
                    row.get("method"), row.get("endpoint") or row.get("target")
                ),
                "description": row.get("description") or row.get("technical_analysis"),
                "impact": row.get("impact"),
                "remediation": row.get("remediation_steps"),
                "evidence": row.get("evidence") or row.get("poc_description"),
            }
        )
        for row in vulnerabilities
    ]


def main() -> int:
    # The local backend runs the agent's shell commands in this same container. A stray TERM that
    # reached this step (seen once, 25 min into a healthy scan) killed it before the gates and
    # artifacts; Satori's own stop still ends in KILL. Children do not inherit a Python handler.
    signal.signal(signal.SIGTERM, lambda *_: print("[gate] step received TERM; continuing"))

    host = os.environ["HOST"]
    model = os.environ["MODEL"]
    mode = os.environ["MODE"]
    wall_timeout = int(os.environ["WALL_TIMEOUT"])
    output = Path(os.environ["OUTPUT"])
    temperature = os.environ.get("TEMPERATURE", "")
    os.environ["PATH"] = ":".join([*TOOL_PATHS, os.environ.get("PATH", "")])

    scratch = Path(tempfile.mkdtemp())
    output.mkdir(parents=True, exist_ok=True)
    prior = ledger.read_prior()
    environment = {
        # A bare MODEL overrides STRIX_LLM and drops its openrouter/ prefix.
        **{name: value for name, value in os.environ.items() if name != "MODEL"},
        "STRIX_RUNTIME_BACKEND": "local",
        "STRIX_RUN_RECORD_TIMINGS": "1",
        "STRIX_TELEMETRY": "0",
        "LITELLM_LOCAL_MODEL_COST_MAP": "True",
        "STRIX_LLM": f"openrouter/{model}",
        "LLM_API_KEY": os.environ["OPENROUTER"],
        "OPENROUTER_API_KEY": os.environ["OPENROUTER"],
        "OPENAI_API_BASE": os.environ["LLM_API_BASE"],
        "OPENAI_BASE_URL": os.environ["LLM_API_BASE"],
        "COLUMNS": "200",
        **({"STRIX_TEMPERATURE": temperature} if temperature else {}),
    }
    if provider := os.environ.get("OPENROUTER_PROVIDER"):
        # Strix merges LLM_EXTRA_BODY into every request body.
        environment["LLM_EXTRA_BODY"] = json.dumps({"provider": json.loads(provider)})

    workspace_args: list[str] = []
    if prior is not None:
        # The local backend roots Strix's workspace in a temp dir, so also place the prior at the
        # /workspace path the instructions and Strix's own file list name.
        WORKSPACE_PRIOR.parent.mkdir(parents=True, exist_ok=True)
        harness.write_json(WORKSPACE_PRIOR, prior.model_dump())
        workspace_args = ["--workspace-file", f"{os.environ['PRIOR']}:prior-findings.json"]
    prior_text = ledger.prior_text(prior, WORKSPACE_PRIOR)
    instruction_file = scratch / "strix-instructions.txt"
    instruction_file.write_text(harness.instructions(host, prior_text, "Strix"), encoding="utf-8")

    print(f"[scan] engine=strix model={model} mode={mode} handoff={int(prior is not None)}")
    exit_code = run_strix(
        [
            "timeout",
            "--signal=INT",
            "--kill-after=30s",
            f"{wall_timeout}s",
            "strix",
            "-n",
            "--target",
            host,
            "--instruction-file",
            str(instruction_file),
            *workspace_args,
            "--scan-mode",
            mode,
            "--max-budget",
            os.environ["BUDGET_USD"],
            "--max-turns",
            "500",
        ],
        environment,
        output / "strix.log",
    )

    # Everything the run left is kept before the exit code is judged, so a failure has evidence.
    runs = sorted(RUNS.rglob("run.json")) if RUNS.is_dir() else []
    if len(runs) != 1:
        raise SystemExit(
            f"[gate] expected exactly one Strix run.json; found {len(runs)} (exit {exit_code})"
        )
    run_dir = runs[0].parent
    shutil.copyfile(runs[0], output / "run.json")
    for name, source in (
        ("vulnerabilities.json", run_dir / "vulnerabilities.json"),
        ("coverage.json", run_dir / "coverage.json"),
        ("agents.json", run_dir / ".state" / "agents.json"),
    ):
        if source.is_file():
            shutil.copyfile(source, output / name)
    documents = {
        name: json.loads((output / name).read_text(encoding="utf-8"))
        for name in ("run.json", "vulnerabilities.json", "coverage.json", "agents.json")
        if (output / name).is_file()
    }
    harness.write_json(output / "spent-usd.json", documents["run.json"]["llm_usage"].get("cost"))

    # Headless Strix exits 2 when it found anything; 124 is our deadline, which it saves its run on.
    deadline = exit_code == 124
    if exit_code not in (0, 2, 124):
        raise SystemExit(f"[gate] Strix exited abnormally: {exit_code}")
    run = documents["run.json"]
    flags = agent_flags(documents.get("agents.json", {}))
    # A run stopped by our deadline or its own budget keeps what it found; it cannot vouch for a
    # clean one.
    if not (deadline or flags["budget_stopped"]) and not completed(run):
        raise SystemExit(
            "[gate] run.json does not prove a completed, substantive scan within the configured scanner budget"
        )
    # Strix may write no vulnerabilities.json for a run that found nothing.
    vulnerabilities = documents.get("vulnerabilities.json", [])
    finding_count = len(vulnerabilities)

    if finding_count == 0:
        metrics = clean_metrics(run, flags, deadline)
        harness.write_json(output / "clean-gate.json", metrics)
        if metrics["reasons"]:
            print(f"[gate] zero-finding run is inconclusive: {','.join(metrics['reasons'])}")
            return 3
    else:
        harness.write_json(
            output / "clean-gate.json",
            {"verdict": "findings_present", "findings": finding_count, "reasons": []},
        )

    return ledger.complete(output, to_findings(vulnerabilities))


if __name__ == "__main__":
    raise SystemExit(main())
