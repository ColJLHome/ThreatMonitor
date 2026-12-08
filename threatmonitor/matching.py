"""Matching scraped text against the monitored software list."""
from __future__ import annotations

import html
import re
from dataclasses import dataclass, field

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")

# Used to filter general-interest sources (e.g. Hacker News) down to security stories.
SECURITY_RE = re.compile(
    r"\b(vulnerab\w*|exploit\w*|cve-\d|zero[- ]day|0[- ]day|breach\w*|ransomware|malware|backdoor\w*|"
    r"rce|remote code execution|security (?:flaw|bug|issue|update|advisory|patch)|flaw\w*|patch(?:es|ed)?|"
    r"hack(?:ed|ers?|ing)?|compromis\w*|supply[- ]chain attack|privilege escalation|injection|leak\w*)\b",
    re.IGNORECASE,
)


@dataclass
class Target:
    """A piece of software we are watching, with its compiled search terms."""

    id: int
    name: str
    vendor: str
    terms: list[str]
    patterns: list[tuple[str, re.Pattern]] = field(default_factory=list)

    @classmethod
    def from_row(cls, row) -> "Target":
        terms = [row["name"].strip()]
        for kw in (row["keywords"] or "").split(","):
            kw = kw.strip()
            if kw and kw.lower() not in {t.lower() for t in terms}:
                terms.append(kw)
        patterns = [(t, term_pattern(t)) for t in terms]
        return cls(id=row["id"], name=row["name"], vendor=row["vendor"] or "", terms=terms, patterns=patterns)

    def match(self, text: str) -> str | None:
        """Return the first term found in text, or None."""
        for term, pat in self.patterns:
            if pat.search(text):
                return term
        return None


def term_pattern(term: str) -> re.Pattern:
    # Word boundaries that also work for terms starting/ending in non-word chars (e.g. "C++", ".NET").
    escaped = re.escape(term)
    return re.compile(rf"(?<![\w]){escaped}(?![\w])", re.IGNORECASE)


BLOCK_RE = re.compile(r"</?(?:p|div|br|li|h[1-6]|blockquote|tr)\b[^>]*>", re.IGNORECASE)


def clean_text(raw: str | None, limit: int | None = 600, paragraphs: bool = False) -> str:
    """Strip HTML to plain text. With paragraphs=True, block elements become newlines."""
    if not raw:
        return ""
    if paragraphs:
        text = html.unescape(TAG_RE.sub(" ", BLOCK_RE.sub("\n", raw)))
        lines = (WS_RE.sub(" ", line).strip() for line in text.split("\n"))
        text = "\n".join(line for line in lines if line)
    else:
        text = WS_RE.sub(" ", html.unescape(TAG_RE.sub(" ", raw))).strip()
    if limit and len(text) > limit:
        text = text[: limit - 1].rsplit(" ", 1)[0] + "…"
    return text


def first_cve(text: str) -> str | None:
    m = CVE_RE.search(text or "")
    return m.group(0).upper() if m else None


def is_security_related(text: str) -> bool:
    return bool(SECURITY_RE.search(text or ""))


def severity_from_cvss(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return None
