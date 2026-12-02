"""Run RAPTOR's web scanner CLI in this process against one host and gate what it reports.

In this process so patches.py can set on its internals what the CLI has no flag for. pipeline.py
passes every input through the environment; PRIOR may be empty.
"""

from __future__ import annotations

import json
import os
import re
import runpy
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urldefrag, urlencode, urljoin, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import harness
import ledger
import patches

VENV = patches.REPO / ".venv"
ARTIFACTS = ("web_findings.json", "web_scan_report.json", "scope-receipt.json")
MAX_PRIOR_SEEDS = 20
MAX_SEED_PARAMS = 10
# Prior text names endpoints as "GET /rest/basket/:id", "/rest/products/search?q=" or full URLs.
PRIOR_URL = re.compile(r"https?://[^\s,;()<>\"'`\\]+|(?<![\w.])/[^\s,;()<>\"'`\\]*")
QUERY_NAME = re.compile(r"[A-Za-z_][\w.\[\]-]{0,63}")
PATH_PLACEHOLDER = re.compile(r"/(?::[A-Za-z_]\w*|\{[^/{}]*\})(?=/|$|\?)")


def prior_seed_urls(hypotheses: Sequence[ledger.Hypothesis], target: str) -> list[str]:
    """Same-origin endpoints the prior names, as crawl seeds carrying their query parameter names.

    Every location is a seed; the other fields only add endpoints that carry a query, since
    engines often name the parameter in a title or evidence rather than in the location.
    """
    origin = urlsplit(target)
    endpoints: dict[str, list[str]] = {}

    def add(raw: str, *, require_query: bool) -> None:
        # Route placeholders become a concrete id so the crawler fetches a real resource.
        parts = urlsplit(urljoin(target, PATH_PLACEHOLDER.sub("/1", urldefrag(raw)[0])))
        if (parts.scheme, parts.netloc) != (origin.scheme, origin.netloc):
            return
        # Only parameter names survive: prior values are untrusted and often attack payloads.
        names = [
            name
            for name, _value in parse_qsl(parts.query, keep_blank_values=True)
            if QUERY_NAME.fullmatch(name)
        ]
        if require_query and not names:
            return
        base = parts._replace(query="", fragment="").geturl()
        if base not in endpoints:
            if len(endpoints) == MAX_PRIOR_SEEDS:
                return
            endpoints[base] = []
        known = endpoints[base]
        for name in names:
            if name not in known and len(known) < MAX_SEED_PARAMS:
                known.append(name)

    for hypothesis in hypotheses:
        for field in ("location", "title", "description", "evidence"):
            for match in PRIOR_URL.finditer(getattr(hypothesis, field)):
                add(match.group(0), require_query=field != "location")
    return [
        f"{base}?{urlencode([(name, '') for name in names])}" if names else base
        for base, names in endpoints.items()
    ]


def prior_block(prior: ledger.Ledger, host: str) -> tuple[str, list[str]]:
    """The untrusted block appended to every structured analysis prompt, and the crawl seeds."""
    block = "\n\n" + ledger.prior_text(prior)
    return block, prior_seed_urls(prior.hypotheses[: ledger.MAX_PRIOR_ITEMS], host)


def scan(
    host: str, machine: Path, output: Path, client: Any, http_deadline: dict[str, bool]
) -> int:
    """Run RAPTOR's scanner CLI as its own __main__ would; the stats are written however it ends."""
    scanner = patches.REPO / "packages" / "web" / "scanner.py"
    exit_code = 1
    try:
        sys.argv = [
            str(scanner),
            "--url", host,
            "--out", str(machine),
            "--project", "-",
            "--approval-level", "active",
            "--rate-limit", "0.5",
            "--max-pages", "75",
            "--max-fuzz-urls", "5",
            "--max-fuzz-params", "10",
            "--max-fuzz-forms", "4",
            "--rank",
            "--mine-params",
        ]  # fmt: skip
        try:
            runpy.run_path(str(scanner), run_name="__main__")
            exit_code = 0
        except SystemExit as exc:
            exit_code = exc.code if isinstance(exc.code, int) else 0 if exc.code is None else 1
            if isinstance(exc.code, str):
                print(exc.code)
    finally:
        stats = client.get_stats()
        stats["fired_models"] = client.get_fired_models()
        stats["http_deadline_reached"] = http_deadline["reached"]
        harness.write_json(output / "llm-stats.json", stats)
        harness.write_json(output / "spent-usd.json", stats["total_cost"])
    return exit_code


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def serves_html(host: str) -> bool | None:
    """Whether the target's / serves an HTML page, for the browser-only header checks. False only
    when the probe saw none: a non-HTML answer, or a redirect to another host. A same-host
    redirect or a failed probe stays None, which leaves every severity as RAPTOR set it."""
    # Direct, not through the egress proxy RAPTOR left in the environment.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    try:
        with opener.open(host, timeout=15) as response:
            status, headers = response.status, response.headers
    except urllib.error.HTTPError as error:
        status, headers = error.code, error.headers
    except OSError, ValueError:
        status, headers = 0, None
    content_type = headers.get("Content-Type", "") if headers else ""
    location = urljoin(host, headers["Location"]) if headers and headers.get("Location") else ""
    html = None
    if 200 <= status < 300 or 400 <= status < 600:
        html = "html" in content_type.lower()
    elif 300 <= status < 400 and location:
        html = False if urlsplit(location).hostname != urlsplit(host).hostname else None
    print(f"[scan] / serves HTML: {json.dumps(html)} ({status}|{content_type}|{location})")
    return html


# RAPTOR's ASVS header checks a browser alone enforces. On a target whose / serves no HTML page (a
# redirect off the host, or an API answering JSON), there is no page for them to protect.
BROWSER_HEADER_CHECKS = frozenset({"V14.4.1", "V14.4.3", "V14.4.4", "V14.4.6", "V14.4.8"})


def calibrated(row: dict[str, Any], serves_html: bool | None, hsts_missing: bool) -> str:
    """RAPTOR rates missing defence-in-depth headers as if exploitable on their own: a missing CSP
    or clickjacking protection is low, and plain HTTP is low once the same scan found HSTS set.
    Keyed on RAPTOR's ASVS check ids, which its titles may reword."""
    check = row.get("check_id")
    severity = ledger.inert(row.get("severity"), 64).lower()
    if serves_html is False and check in BROWSER_HEADER_CHECKS:
        return "info"
    if check == "V14.4.1" and severity == "high":
        return "low"
    if check == "V14.4.4" and severity == "medium":
        return "low"
    if check == "V9.1.1" and severity in {"critical", "high"}:
        return "medium" if hsts_missing else "low"
    return severity


def to_findings(document: dict[str, Any], serves_html: bool | None) -> list[ledger.Finding]:
    rows = document["findings"]
    hsts_missing = any(row.get("check_id") == "V14.4.5" for row in rows)
    return [
        ledger.Finding.model_validate(
            {
                "title": row.get("title") or row.get("vuln_type"),
                "severity": calibrated(row, serves_html, hsts_missing),
                "location": ledger.location(row.get("method"), row.get("url")),
                "description": row.get("description"),
                "remediation": row.get("recommendation"),
                "evidence": row.get("evidence"),
            }
        )
        for row in rows
    ]


def summarize(findings: dict[str, Any], report: dict[str, Any]) -> None:
    """The crawl counts come from the crawl artifact: upstream's closing print reads a key the
    crawl never sets, so it always says 0 parameters."""
    crawl = report.get("crawl") or {}
    print(f"[scan] Pages crawled: {crawl.get('total_pages', 0)}")
    print(f"[scan] Parameters found: {crawl.get('total_parameters', 0)}")
    keys = ("severity", "vuln_type", "status", "title")
    for line in sorted(
        "[finding] " + " ".join(str(row.get(key)) for key in keys) for row in findings["findings"]
    ):
        print(line)


def main() -> int:
    # RAPTOR's packages exist only in its own venv under REPO; the image's venv and PYTHONPATH
    # belong to Strix.
    if Path(sys.prefix).resolve() != VENV.resolve():
        os.environ.pop("VIRTUAL_ENV", None)
        os.environ.pop("PYTHONPATH", None)
        python = str(VENV / "bin" / "python")
        os.execv(python, [python, str(Path(__file__).resolve())])

    host = os.environ["HOST"]
    model = os.environ["MODEL"]
    output = Path(os.environ["OUTPUT"])
    if model not in patches.MODEL_LIMITS:
        known = ", ".join(patches.MODEL_LIMITS)
        raise SystemExit(f"[preflight] RAPTOR has no limits for {model}; it knows {known}")
    max_seconds = int(os.environ["MAX_SECONDS"])
    max_calls = int(os.environ["MAX_CALLS"])
    # Satori runs the container as root, not the checkout's owner, and git refuses a foreign repo.
    commit = subprocess.run(
        [
            "git",
            "-c",
            f"safe.directory={patches.REPO}",
            "-C",
            str(patches.REPO),
            "rev-parse",
            "HEAD",
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()

    machine = output / "raptor-machine"
    output.mkdir(parents=True, exist_ok=True)
    prior_ledger = ledger.read_prior()
    prior = prior_block(prior_ledger, host) if prior_ledger is not None else None
    print(f"[scan] engine=raptor commit={commit} model={model} handoff={int(prior is not None)}")
    client, http_deadline = patches.install(model, host, max_seconds, max_calls, prior)
    exit_code = scan(host, machine, output, client, http_deadline)
    if exit_code != 0:
        raise SystemExit(f"[gate] RAPTOR exited abnormally: {exit_code}")

    documents = {
        name: json.loads((machine / name).read_text(encoding="utf-8")) for name in ARTIFACTS
    }
    findings = documents["web_findings.json"]
    report = documents["web_scan_report.json"]
    if report.get("error"):
        raise SystemExit("[gate] web_scan_report.json records a failed scan")
    summarize(findings, report)
    scope = documents["scope-receipt.json"]
    allowed = [harness.origin(url) for url in scope["allowed_origins"]]
    if scope["approval_level"] != "active" or allowed != [harness.origin(host)]:
        raise SystemExit("[gate] RAPTOR's scope receipt is not active testing of HOST alone")

    harness.write_json(output / "web_scan_report.json", report)
    harness.write_json(output / "web_findings.json", findings)
    return ledger.complete(output, to_findings(findings, serves_html(host)))


if __name__ == "__main__":
    raise SystemExit(main())
