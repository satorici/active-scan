"""The run's result: the merged ledger's hypotheses, clustered across engines into RiskPoint issues.

One issue per vulnerability, wherever and by however many engines it was reported. RiskPoint
validates the list against its Issue contract and derives each issue's priority itself.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Literal, NamedTuple

import harness
import ledger


class Class(NamedTuple):
    id: str
    label: str
    pattern: str
    # `host`: one issue per site whatever path an engine pinned it to; `path`: one per endpoint.
    scope: Literal["host", "path"]
    # Anything not disclosed or misconfigured is an exploitable weakness, Protect's to prevent;
    # Respond and Recover are never assigned, as a web pentest cannot observe them.
    domain: str = "protect"


# Order is precedence: a title matching two classes takes the first, so "DOM XSS via a forged JWT" is
# an XSS.
CLASSES = [
    # An engine's own label for a test that found nothing. Not a vulnerability: it is kept to
    # dispute what it refutes, never emitted as an issue.
    Class(
        "negative_result",
        "Negative result",
        r"\bnegative[\s-]+results?\b|\bnot exploitable\b|\bno exploit achieved\b",
        "path",
    ),
    Class("sqli", "SQL injection", r"(?<!no)sql[\s-]*injection|\bsqli\b|union[\s-]based", "path"),
    Class(
        "nosqli",
        "NoSQL injection",
        r"nosql|\$where|jsonpath|server[\s-]side javascript injection|\bssji\b",
        "path",
    ),
    Class("xss", "Cross-site scripting", r"\bxss\b|cross[\s-]site scripting", "path"),
    Class(
        "jwt_forgery",
        "JWT signature bypass",
        r"""alg[\s:=`'"]*none|unsigned (?:jwt|token)|forged (?:unsigned )?(?:jwt|token)|jwt .*signature bypass""",
        "host",
    ),
    Class(
        "mass_assignment",
        "Mass assignment",
        r"mass[\s-]assignment|privileged signup|role[\s:]*admin.*registration|client-controlled role",
        "path",
    ),
    Class(
        "idor",
        "Broken object-level authorization",
        r"\bidor\b|\bbola\b|object[\s-]level|cross[\s-]user|other users'?|another user|any user'?s|\bids?\s+enumeration",
        "path",
    ),
    Class(
        "function_authz",
        "Broken function-level authorization",
        r"function[\s-]level|\bbfla\b",
        "path",
    ),
    Class(
        "open_redirect",
        "Open redirect",
        r"open redirect|unvalidated redirect|redirect_to\b.*\bunvalidated",
        "path",
    ),
    Class(
        "ssrf", "Server-side request forgery", r"\bssrf\b|server[\s-]side request forgery", "path"
    ),
    Class(
        "path_traversal",
        "Path traversal",
        r"path traversal|null[\s-]byte|extension (?:filter|blacklist|allowlist)",
        "path",
    ),
    Class(
        "file_upload",
        "Unrestricted file upload",
        r"file[\s-]upload|upload filter|unrestricted .*upload",
        "path",
    ),
    Class("captcha", "CAPTCHA bypass", r"captcha", "path"),
    Class("security_question", "Security-question disclosure", r"security[\s-]question", "path"),
    Class("totp_2fa", "2FA secret disclosure", r"\b2fa\b|totp", "path"),
    Class(
        "price_manipulation",
        "Price manipulation",
        r"negative[\s-]quantit|negative[\s-]total|price manipulation|fractional quantit",
        "path",
    ),
    Class(
        "password_hash_exposure",
        "Password hash exposure",
        r"\bmd5\b|password hash",
        "path",
        "identify",
    ),
    Class("directory_listing", "Directory listing", r"directory listing", "path", "identify"),
    Class(
        "config_disclosure",
        "Configuration disclosure",
        r"configuration disclos|application-configuration|admin configuration",
        "path",
        "identify",
    ),
    Class("metrics_exposure", "Metrics exposure", r"/metrics\b|prometheus", "path", "identify"),
    Class("verbose_errors", "Verbose errors", r"stack trace|verbose error", "host", "identify"),
    Class(
        "cookie_flags",
        "Insecure cookie attributes",
        r"\bhttponly\b|\bsamesite\b|secure flag|cookie (?:flags|attributes)",
        "host",
    ),
    Class(
        "missing_headers",
        "Missing security headers",
        r"content-security-policy|\bcsp\b|\bhsts\b|strict-transport|referrer-policy|permissions-policy|x-content-type-options|nosniff|x-frame-options|clickjacking|security headers",
        "host",
        "identify",
    ),
    Class(
        "http_no_https",
        "HTTP not redirected to HTTPS",
        r"http not redirected|plain http|http-to-https|without redirect to https",
        "host",
        "govern",
    ),
    Class(
        "api_docs_exposure",
        "API documentation exposed",
        r"swagger|openapi|api-docs",
        "path",
        "identify",
    ),
    Class(
        "sensitive_files",
        "Sensitive files exposed",
        r"sensitive files|sensitive-file|debug endpoints|\.env\b|\.git\b|dependency manifest|composer\.(?:json|lock)|package(?:-lock)?\.json",
        "path",
        "identify",
    ),
]
BY_ID = {entry.id: entry for entry in CLASSES}
# A finding no class matched: never merged, as it has no class to merge on.
OTHER = Class("other", "Other", "", "path")
# ASCII \w, \d and \b, as the JavaScript matcher this replaced had: an issue's key must not change
# across rescans, or its triage stops following it.
FLAGS = re.IGNORECASE | re.ASCII

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
METHOD = re.compile(rf"\b({'|'.join(METHODS)})\b", re.ASCII)
METHOD_BEFORE_PATH = re.compile(rf"\b({'|'.join(METHODS)})\s+(?:https?://[^\s/]+)?(/\S*)", re.ASCII)
ORIGIN = re.compile(r"https?://[^\s/]+", re.ASCII)
PATH = re.compile(r"/[\w\-./:{}%#?=&]*", re.ASCII)
# Route parameters, numeric ids and hashes name one resource; engines spell them differently.
# A long token with a digit (`5267-14c0456ffba657b5`) is an id; a short one (`2fa`, `v2`) is a name.
ID_SEGMENT = re.compile(r":\w+|\{[^}]*\}|\d+|[0-9a-f]{8,}|(?=[\w-]*\d)[\w-]{8,}", FLAGS)

SEVERITY_IMPACT = {"critical": 0.95, "high": 0.8, "medium": 0.5, "low": 0.25, "info": 0.1}
# FULL weight: a pentest finding is confirmed, exploited exposure, so severity alone differentiates.
WEIGHT = 1
MAX_EVIDENCE_CHARS = 2_000


def normalized_path(raw: str) -> str | None:
    if raw.startswith("/#"):
        route = normalized_path(raw[2:].split("?")[0] or "/")
        return f"/#{route}" if route else "/#/"
    # A title's prose runs into the path: "POST /api/Users: anyone registers as admin".
    trimmed = re.sub(r"[:.,;)\]]+$", "", re.split(r"[?#]", raw)[0])
    segments = [
        "{id}" if ID_SEGMENT.fullmatch(segment) else segment.lower()
        for segment in trimmed.split("/")
        if segment
    ]
    return "/" + "/".join(segments) if segments else None


def first_path(text: str) -> str | None:
    # A bare origin names the site, not a path: its `//` must not read as one.
    for match in PATH.finditer(ORIGIN.sub(" ", text)):
        path = normalized_path(match.group(0))
        if path:
            return path
    return None


def class_of(text: str, refuted: bool = False) -> str | None:
    for entry in CLASSES:
        if refuted and entry.id == "negative_result":
            continue
        if re.search(entry.pattern, text, FLAGS):
            return entry.id
    return None


def member(hypothesis: ledger.Hypothesis) -> dict[str, Any]:
    """What each engine-reported finding is and where, from its location, else its title."""
    location, title = hypothesis.location, hypothesis.title
    method = METHOD.search(location) or METHOD_BEFORE_PATH.search(title)
    return {
        "id": hypothesis.id,
        "title": title,
        "severity": hypothesis.severity,
        "description": hypothesis.description,
        "remediation": hypothesis.remediation,
        "needs_review": hypothesis.needs_review,
        "evidence": hypothesis.evidence,
        "method": method.group(1) if method else None,
        "path": first_path(location) or first_path(title),
        "location": location,
        "class_id": class_of(title) or class_of(hypothesis.description) or OTHER.id,
        "engines": sorted({seen.engine for seen in hypothesis.observed_by}),
    }


def cluster_key(finding: dict[str, Any]) -> str:
    class_id = finding["class_id"]
    if BY_ID.get(class_id, OTHER).scope == "host":
        return f"{class_id}:*"
    # An unclassified finding, or one with no endpoint, never merges on a key it cannot prove.
    if class_id == OTHER.id or not finding["path"]:
        return f"{class_id}:?{finding['id']}"
    return f"{class_id}:{finding['path']}"


def clusters(hypotheses: list[ledger.Hypothesis]) -> list[dict[str, Any]]:
    """One cluster per vulnerability; engines' negative results dispute what they name."""
    # Ledger order follows stage timing; sorting by id makes the result depend on content alone.
    members = sorted(
        (member(hypothesis) for hypothesis in hypotheses),
        key=lambda finding: finding["id"],
    )
    by_key: dict[str, dict[str, Any]] = {}
    negatives = []
    for finding in members:
        if finding["class_id"] == "negative_result":
            negatives.append(finding)
            continue
        key = cluster_key(finding)
        cluster = by_key.get(key)
        if cluster is None:
            site_wide = key.endswith(":*")
            by_key[key] = {
                "key": key,
                "class_id": finding["class_id"],
                "path": None if site_wide else finding["path"],
                "method": finding["method"],
                "severity": finding["severity"],
                "engines": list(finding["engines"]),
                "members": [finding],
                "disputed_by": [],
            }
            continue
        cluster["members"].append(finding)
        cluster["method"] = cluster["method"] or finding["method"]
        if ledger.RANK[finding["severity"]] > ledger.RANK[cluster["severity"]]:
            cluster["severity"] = finding["severity"]
        cluster["engines"] = sorted({*cluster["engines"], *finding["engines"]})

    for negative in negatives:
        # The class it says it ruled out: its title read past its own negative label.
        refuted = class_of(negative["title"], refuted=True)
        # Ruling out a traversal on /ftp says nothing about the directory listing on /ftp, so a
        # named class narrows the dispute to it; with no endpoint, the class alone decides.
        for cluster in by_key.values():
            if negative["path"] and cluster["path"] != negative["path"]:
                continue
            names = (
                negative["path"] is not None if refuted is None else cluster["class_id"] == refuted
            )
            if not names:
                continue
            for engine in negative["engines"]:
                cluster["disputed_by"].append(f"{engine}: {negative['title']}")

    return sorted(
        by_key.values(),
        key=lambda cluster: (
            -ledger.RANK[cluster["severity"]],
            -len(cluster["engines"]),
            cluster["key"],
        ),
    )


def issue(cluster: dict[str, Any]) -> dict[str, Any]:
    """The gravest member speaks for the cluster, each engine keeps the evidence of the gravest member
    it saw, and an engine's own negative result marks it disputed. The ledger carries no CWE or
    CVSS, so severity alone places it."""
    severity = cluster["severity"]
    # Stable, so equal severities keep the id order that makes the result content-only.
    members = sorted(cluster["members"], key=lambda m: -ledger.RANK[m["severity"]])
    lead = members[0]
    entry = BY_ID.get(cluster["class_id"], OTHER)
    titles = list(dict.fromkeys(m["title"] for m in members))
    # A site-wide cluster gathers distinct findings (CSP, HSTS, nosniff): no one member's text speaks
    # for the rest, so it is named by its class and lists them.
    gathered = entry.scope == "host" and len(titles) > 1
    evidence = []
    for engine in cluster["engines"]:
        seen = next(
            (m["evidence"] for m in members if engine in m["engines"] and m["evidence"]), ""
        )
        if seen:
            evidence.append(f"{engine}: {seen[:MAX_EVIDENCE_CHARS]}")
    meta = {
        "engines": ", ".join(cluster["engines"]),
        "findings": str(len(members)),
        "probabilityKind": "severity",
    }
    # Only when no engine stands behind it: another engine's independent report confirms it.
    if all(m["needs_review"] for m in members):
        meta["verification"] = "needs manual verification"
    if cluster["disputed_by"]:
        meta["disputed"] = "; ".join(cluster["disputed_by"])
    if cluster["path"]:
        location = " ".join(part for part in (cluster["method"], cluster["path"]) if part)
    elif cluster["key"].endswith(":*"):
        location = "Site-wide"
    else:
        location = lead["location"]
    if gathered:
        title, description = entry.label, "\n".join(f"- {listed}" for listed in titles)
        remediation = "\n".join(
            dict.fromkeys(m["remediation"] for m in members if m["remediation"])
        )
    else:
        title, description = lead["title"], lead["description"]
        # The lead's own fix, else any engine's: one that saw the same finding names the same fix.
        remediation = lead["remediation"] or next(
            (m["remediation"] for m in members if m["remediation"]), ""
        )
    fields = {
        "id": cluster["key"],
        "key": cluster["key"],
        "title": title,
        "severity": severity,
        "group": severity.capitalize(),
        "subtitle": entry.label,
        "location": location or None,
        "description": description or None,
        "remediation": remediation or None,
        "domain": entry.domain,
        "weight": WEIGHT,
        "evImpact": SEVERITY_IMPACT[severity],
        "probability": SEVERITY_IMPACT[severity],
        "evidence": evidence or None,
        "meta": meta,
    }
    return {key: value for key, value in fields.items() if value is not None}


def write(hypotheses: list[ledger.Hypothesis], output: Path) -> None:
    harness.write_json(
        output, [issue(cluster) for cluster in clusters(hypotheses)], sort_keys=False
    )
