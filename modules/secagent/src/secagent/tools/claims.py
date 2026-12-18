"""Check model-written text against the evidence. No model is involved.

The checks are text patterns, so they catch common false claims, not every
possible one. When in doubt they block: the verdict table carries the facts,
and the model's wording is optional.
"""

from __future__ import annotations

import re
from typing import Any

from secagent.tools.evidence import FIXED, STILL_OPEN, UNKNOWN, count_verdicts

MAX_TEXT = 800

_CVE = re.compile(r"\bCVE-\d{4}-\d+\b", re.IGNORECASE)
_VERSION = re.compile(r"(?<![\w.-])v?(\d+(?:\.\d+)+[a-z]{0,2})(?![\w-]|\.\d)")
_DONE = r"(?:fixed|resolved|patched|remediated|eliminated|removed|mitigated|addressed|secure|secured|safe)"
_DONE_RE = re.compile(rf"\b{_DONE}\b", re.IGNORECASE)
_EVERY = re.compile(r"\b(?:all|every|each|fully|completely|entirely|100%)", re.IGNORECASE)
_KIND = r"(?:known|more|further|other|remaining|outstanding|open|new|unresolved|security|critical|high)"
_NONE_LEFT = re.compile(
    rf"\b(?:no|zero|0)\s+(?:{_KIND}\s+){{0,3}}(?:vulnerabilit(?:y|ies)|cves?|issues|risks?)\b"
    r"|\b(?:none|nothing)\s+(?:remains?|left)\b|\bfree of\b|\bvulnerability-free\b",
    re.IGNORECASE,
)
_NOT_PROVEN = re.compile(
    r"\b(?:not all|none of|not|never|cannot|can't|could not|couldn't|unable to)\s+(?:[\w-]+\s+){0,5}"
    rf"(?:{_DONE}|confirm\w*|verif\w*|prove\w*|proven)\b",
    re.IGNORECASE,
)
_COUNT = re.compile(
    rf"\b(\d+)\s+(?:[\w-]+\s+){{0,3}}(?:cves?|vulnerabilities|issues)\s+(?:[\w-]+\s+){{0,3}}{_DONE}\b",
    re.IGNORECASE,
)
_CLAUSE = re.compile(
    r"(?<=[.!?])\s+|[;\n]|,?\s+\b(?:while|whereas|but|although|however)\b", re.IGNORECASE
)


def clean_text(text: Any) -> str:
    """One line of plain text: no Markdown links, code, tables, or HTML."""
    plain = re.sub(r"[\[\]<>|`*#]", "", str(text or ""))
    return " ".join(plain.split())[:MAX_TEXT]


def check_claims(
    text: str,
    rows: list[dict[str, Any]],
    known_cves: set[str],
    known_versions: set[str],
) -> list[str]:
    """Return the reasons to block the text. An empty list means nothing contradicts it.

    rows are the verdicts in force now. With no rows, nothing has been proven fixed.
    """
    problems: list[str] = []

    def add(problem: str) -> None:
        if problem not in problems:
            problems.append(problem)

    for cve in _CVE.findall(text):
        if cve.upper() not in known_cves:
            add(f"names {cve.upper()}, which is not in the evidence")
    for version in _VERSION.findall(text):
        if version not in known_versions:
            add(f"names version {version}, which is not in the evidence")

    packages = {str(r["package"]).lower() for r in rows}
    counts = count_verdicts(rows)
    proven = {counts[FIXED]} | {
        count_verdicts([r for r in rows if str(r["package"]).lower() == p])[FIXED] for p in packages
    }

    for clause in _CLAUSE.split(text):
        if not clause:
            continue
        named_cves = {c.upper() for c in _CVE.findall(clause)}
        named_packages = {
            p for p in packages if re.search(rf"(?<![\w-]){re.escape(p)}(?![\w-])", clause, re.IGNORECASE)
        }
        if named_cves:
            # An invented CVE matches nothing, so judge the claim against the whole run.
            scope = [r for r in rows if r["cve"] in named_cves] or rows
        elif named_packages:
            scope = [r for r in rows if str(r["package"]).lower() in named_packages]
        else:
            scope = rows
        in_scope = count_verdicts(scope)
        gap = f"{in_scope[STILL_OPEN]} still open and {in_scope[UNKNOWN]} unknown"
        unproven = not scope or in_scope[STILL_OPEN] + in_scope[UNKNOWN] > 0

        none_left = _NONE_LEFT.search(clause)
        if none_left:
            only_open = re.search(r"\bopen\b", clause, re.IGNORECASE) and scope
            if in_scope[STILL_OPEN] if only_open else unproven:
                add(f"says nothing is left, but the evidence shows {gap}")
        if _NOT_PROVEN.search(clause) or not _DONE_RE.search(clause):
            continue
        for number in _COUNT.findall(clause):
            if int(number) not in proven:
                add(f"says {number} are fixed, but {counts[FIXED]} are proven fixed")
        if unproven and (_EVERY.search(clause) or named_cves or named_packages):
            add(f"claims a complete fix, but the evidence shows {gap}")
    return problems
