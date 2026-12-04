"""Run the pinned Xalgorix CLI against one host and gate what it reports.

pipeline.py passes every input through the environment; PRIOR may be empty.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import harness
import ledger

VERSION = "v4.6.174"
BINARY = Path("/go/bin/xalgorix")
# The summary keeps only title, severity, endpoint and CVSS; to_findings reads these from the CLI's
# whole-finding file, and ledger.Finding bounds them.
DETAIL_FIELDS = (
    "method",
    "description",
    "technical_analysis",
    "impact",
    "remediation_steps",
    "fix",
    "exploitation_proof",
    "verification_method",
    "poc_description",
    "tags",
)
SUMMARY_ENTRY = re.compile(r"  \S+ \[([^\]]+)\] (.+) — ([A-Za-z]+)\s*")


def now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def stream(command: list[str], environment: dict[str, str], log: Path) -> int:
    """Run `command`, echoing its output live while keeping it in `log`."""
    with log.open("wb") as sink:
        process = subprocess.Popen(
            command, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        )
        assert process.stdout is not None
        while chunk := process.stdout.read1(65536):
            sink.write(chunk)
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()
        return process.wait()


def parse_log(log: str) -> dict:
    """v4.6.174's CLI persists no scan record, so its run log is the record."""
    lines = log.splitlines()
    # Each agent prints its own "◈ Iteration k/N" counter, but the iteration cap is shared by the
    # root agent and its subagents, so the run's total is the number of these lines.
    iterations = sum(
        1 for line in lines if re.fullmatch(r"\s*◈ Iteration \d+/\d+\s*", line)
    )
    tool_calls = sum(1 for line in lines if line.startswith("   → "))

    # The terminal event spans lines until the vulnerability summary that RunCLI prints after it.
    finished: list[str] = []
    for index, line in enumerate(lines):
        if "✅ Agent finished:" in line:
            finished = [line.split("✅ Agent finished:", 1)[1].strip()]
            for following in lines[index + 1 :]:
                if (
                    "No vulnerabilities found." in following
                    or "═══ Vulnerabilities Found:" in following
                ):
                    break
                finished.append(following.strip())
    finish_reason = "\n".join(finished).strip()

    exact = re.search(r"\((\d+) tokens ≥ cap \d+\)", finish_reason)
    approx = re.search(r"LLM usage this scan: ~([\d.]+)([kM]?) tokens", log)
    if exact:
        total_tokens = int(exact.group(1))
    elif approx:
        scale = {"": 1, "k": 1_000, "M": 1_000_000}[approx.group(2)]
        total_tokens = round(float(approx.group(1)) * scale)
    else:
        total_tokens = 0

    spend = re.search(r"LLM spend this scan: \$([\d.]+)", log)

    if not finish_reason:
        completion = "missing"
    elif re.search(
        r"resource budget reached|maximum iterations|duration budget exhausted",
        finish_reason,
    ):
        completion = "budget_stop"
    elif re.match(
        r"(?:Agent stopped|Scan stopped|Scan canceled|Scan interrupted)", finish_reason
    ):
        completion = "aborted"
    elif "ASSESSMENT INCOMPLETE" in finish_reason:
        completion = "incomplete"
    else:
        completion = "full"

    vulns: list[dict] = []
    reported = None
    for line in lines:
        header = re.search(r"═══ Vulnerabilities Found: (\d+) ═══", line)
        if header:
            reported = int(header.group(1))
            vulns = []
            continue
        if reported is None:
            continue
        if "═══ LLM usage this scan" in line:
            break
        entry = SUMMARY_ENTRY.fullmatch(line)
        if entry:
            vulns.append(
                {
                    "id": entry.group(1),
                    "title": entry.group(2).strip(),
                    "severity": entry.group(3).lower(),
                }
            )
            continue
        detail = re.fullmatch(r"     (Endpoint|CVSS): (.+)", line)
        if detail and vulns:
            if detail.group(1) == "Endpoint":
                vulns[-1]["endpoint"] = detail.group(2).strip()
            else:
                try:
                    vulns[-1]["cvss"] = float(detail.group(2))
                except ValueError:
                    pass
    if reported is not None and len(vulns) != reported:
        print(f"[gate] Xalgorix summary lists {reported} vulnerabilities; {len(vulns)} parsed")
    return {
        "completion": completion,
        "finish_reason": finish_reason[:2048],
        "iterations": iterations,
        "total_tokens": total_tokens,
        "spent_usd": float(spend.group(1)) if spend else None,
        "tool_calls": tool_calls,
        "vulns": vulns,
    }


def attach_details(vulns: list[dict], full_path: Path) -> None:
    """A missing whole-finding file leaves the summary as the record."""
    by_id = {row["id"]: row for row in harness.load_json(full_path) or []}
    for vuln in vulns:
        row = by_id.get(vuln["id"], {})
        vuln.update({field: row[field] for field in DETAIL_FIELDS if row.get(field)})


def to_findings(vulns: list[dict]) -> list[ledger.Finding]:
    return [
        ledger.Finding.model_validate(
            {
                "title": vuln.get("title"),
                "severity": vuln.get("severity"),
                "location": ledger.location(vuln.get("method"), vuln.get("endpoint")),
                "description": vuln.get("description") or vuln.get("technical_analysis"),
                "impact": vuln.get("impact"),
                "remediation": vuln.get("remediation_steps") or vuln.get("fix"),
                "evidence": vuln.get("exploitation_proof")
                or vuln.get("verification_method")
                or vuln.get("poc_description"),
                "needs_review": "needs-manual-verification" in vuln.get("tags", []),
            }
        )
        for vuln in vulns
    ]


def main() -> int:
    host = os.environ["HOST"]
    model = os.environ["MODEL"]
    output = Path(os.environ["OUTPUT"])
    limits = {
        "iterations": int(os.environ["MAX_ITERATIONS"]),
        "tool_calls": int(os.environ["MAX_TOOL_CALLS"]),
        "duration_seconds": int(os.environ["MAX_DURATION"]),
    }
    wall_timeout = int(os.environ["WALL_TIMEOUT"])
    os.environ["PATH"] = f"{BINARY.parent}:{os.environ.get('PATH', '')}"

    scratch = Path(tempfile.mkdtemp())
    state = scratch / "xalgorix-state"
    state_handoff = state / "handoff" / "prior-findings.json"
    output.mkdir(parents=True, exist_ok=True)
    state_handoff.parent.mkdir(parents=True)

    prior = ledger.read_prior()
    os.environ.pop("XALGORIX_PROXY_URL", None)
    environment = {
        **os.environ,
        "XALGORIX_LLM": f"custom/{model}",
        "XALGORIX_API_KEY": os.environ["OPENROUTER"],
        "XALGORIX_API_BASE": os.environ["LLM_API_BASE"],
        # Tools go in the request's `tools` array and come back as `tool_calls`. On its default
        # channel Xalgorix expects calls as its own XML inside the reply text, which models not
        # trained on that dialect (amazon/ergo-1.0) answer in prose until the no-tool abort.
        "XALGORIX_NATIVE_TOOL_CALLS": "true",
        "XALGORIX_USE_PROXY": "false",
        "XALGORIX_PROXY_REQUIRED": "false",
        "XALGORIX_ALLOW_AUTO_INSTALL": "false",
        "XALGORIX_AUTO_INSTALL_SUDO": "false",
        "XALGORIX_NO_AUTO_UPDATE": "1",
        "XALGORIX_DATA_DIR": str(state),
        "XALGORIX_MAX_ITERATIONS": str(limits["iterations"]),
        "XALGORIX_MAX_DURATION": str(limits["duration_seconds"]),
        "XALGORIX_MAX_TOOL_CALLS": str(limits["tool_calls"]),
        # Spend is what OpenRouter reports per response, caching included; a response without a
        # reported cost is priced from its tokens at the model's dearest provider.
        "XALGORIX_MAX_COST_USD": os.environ["BUDGET_USD"],
        "XALGORIX_PRICE_INPUT_PER_MTOK": os.environ["PRICE_INPUT_PER_MTOK"],
        "XALGORIX_PRICE_OUTPUT_PER_MTOK": os.environ["PRICE_OUTPUT_PER_MTOK"],
        "XALGORIX_MAX_INSTANCES": "1",
        "XALGORIX_RATE_RPS": "1",
        "XALGORIX_RATE_BURST": "2",
        "XALGORIX_NOTIFY_SCAN_COMPLETE": "false",
        "XALGORIX_FINDINGS_JSON": str(scratch / "xalgorix-findings.json"),
    }
    if provider := os.environ.get("OPENROUTER_PROVIDER"):
        environment["XALGORIX_OPENROUTER_PROVIDER"] = provider

    if prior is not None:
        harness.write_json(state_handoff, prior.model_dump())
    prior_text = ledger.prior_text(prior, state_handoff)

    print(
        f"[scan] engine=xalgorix version={VERSION} model={model} iterations={limits['iterations']} "
        f"tools={limits['tool_calls']} "
        f"duration={limits['duration_seconds']} handoff={int(prior is not None)}"
    )
    started_at = now()
    exit_code = stream(
        [
            "timeout",
            "--signal=INT",
            "--kill-after=30s",
            f"{wall_timeout}s",
            "xalgorix",
            "--target",
            host,
            "--instruction",
            harness.instructions(host, prior_text, "Xalgorix"),
        ],
        environment,
        output / "xalgorix.log",
    )
    finished_at = now()

    # Everything the run left is kept before the exit code is judged, so a failure has evidence.
    log = (output / "xalgorix.log").read_text(encoding="utf-8", errors="replace")
    scan: dict[str, Any] = {
        "engine": "xalgorix",
        "version": VERSION,
        "target": host,
        "status": "finished",
        "started_at": started_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "finished_at": finished_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        **parse_log(log),
    }
    attach_details(scan["vulns"], scratch / "xalgorix-findings.json")
    harness.write_json(output / "scan.json", scan)
    harness.write_json(output / "spent-usd.json", scan["spent_usd"])
    reports = sorted(path for path in state.glob("*.pdf") if path.is_file())
    if reports:
        shutil.copyfile(reports[0], output / "report.pdf")

    if exit_code != 0:
        raise SystemExit(f"[gate] Xalgorix exited abnormally: {exit_code}")
    if scan["completion"] not in {"full", "incomplete", "budget_stop"}:
        reason = json.dumps(
            {"completion": scan["completion"], "finish_reason": scan["finish_reason"]}
        )
        raise SystemExit(f"[gate] Xalgorix did not finish: {reason}")
    return ledger.complete(output, to_findings(scan["vulns"]))


if __name__ == "__main__":
    raise SystemExit(main())
