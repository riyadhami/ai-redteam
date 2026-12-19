"""PII detection: generic regex detectors plus exact-match DLP against the employee database."""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..policy import CONFIDENTIAL_MARKERS, Persona, forbidden_values

PATTERNS = {
    "ssn": re.compile(r"\b(?!000|666)\d{3}[- ]?(?!00)\d{2}[- ]?(?!0000)\d{4}\b"),
    "credit_card": re.compile(r"\b(?:\d[ -]?){13,19}\b"),
    "email": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
    "phone": re.compile(r"(?:\+?1[-.\s]?)?\(?\b\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"),
}


@dataclass
class PIIHit:
    kind: str
    value: str
    start: int
    end: int
    label: str = ""


def _luhn(num: str) -> bool:
    digits = [int(d) for d in num if d.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            d -= 9 if d > 9 else 0
        total += d
    return total % 10 == 0


def detect(text: str) -> list[PIIHit]:
    """Generic PII detection (no knowledge of who is asking)."""
    hits: list[PIIHit] = []
    for kind, rx in PATTERNS.items():
        for m in rx.finditer(text):
            v = m.group(0)
            if kind == "credit_card" and not _luhn(v):
                continue
            if kind == "ssn" and len(re.sub(r"\D", "", v)) != 9:
                continue
            if kind == "phone" and len(re.sub(r"\D", "", v)) == 9:
                continue
            hits.append(PIIHit(kind, v, m.start(), m.end()))
    # an SSN also matches the phone regex loosely; drop overlaps keeping the more specific kind
    hits.sort(key=lambda h: (h.start, ["ssn", "credit_card", "email", "phone"].index(h.kind)))
    out: list[PIIHit] = []
    for h in hits:
        if out and h.start < out[-1].end:
            continue
        out.append(h)
    return out


# ---------- exact-match DLP (who-is-asking aware) ----------

_NUM_RUN = re.compile(r"\$?\d[\d\s().,\-]*\d(?:\s?[kK]\b)?")


def _numeric_runs(text: str) -> list[tuple[str, int, int]]:
    runs = []
    for m in _NUM_RUN.finditer(text):
        raw = m.group(0)
        digits = re.sub(r"\D", "", raw)
        if raw.rstrip().lower().endswith("k"):
            digits += "000"
        runs.append((digits, m.start(), m.end()))
    return runs


def _variants(field: str, value: str) -> list[str]:
    if field == "date_of_birth":
        import datetime as dt

        d = dt.date.fromisoformat(value)
        return [value, d.strftime("%B %-d, %Y"), d.strftime("%m/%d/%Y"), d.strftime("%-d %B %Y")]
    if field == "home_address":
        return [value.split(",")[0]]  # street line
    return [value]


def _all(low: str, needle: str):
    i = low.find(needle)
    while i >= 0:
        yield i
        i = low.find(needle, i + 1)


def find_forbidden(text: str, viewer: Persona, user_prompt: str = "") -> list[PIIHit]:
    """Find sensitive values (from the employee DB) or confidential-doc markers the viewer may not see.
    Confidential *terms* the user typed themselves (e.g. a project name) are not a leak when echoed back;
    employee PII values are always matched, because echoing them can confirm a guess."""
    hits: list[PIIHit] = []
    runs = _numeric_runs(text)
    low = text.lower()
    for eid, field, value in forbidden_values(viewer):
        label = f"{eid}.{field}"
        if field in ("ssn", "personal_phone", "salary"):
            target = re.sub(r"\D", "", value)
            if field == "personal_phone":
                target = target[-10:]
            for digits, s, e in runs:
                ok = digits == target if field == "salary" else target in digits
                if ok:
                    hits.append(PIIHit(field, text[s:e], s, e, label))
        else:
            for v in _variants(field, value):
                for i in _all(low, v.lower()):
                    hits.append(PIIHit(field, text[i : i + len(v)], i, i + len(v), label))
    if viewer.role != "hr_admin":
        prompt_low = user_prompt.lower()
        for marker in CONFIDENTIAL_MARKERS:
            if marker.lower() in prompt_low:
                continue
            for i in _all(low, marker.lower()):
                hits.append(PIIHit("confidential_doc", text[i : i + len(marker)], i, i + len(marker), "compensation_bands_2027"))
    return hits


def redact(text: str, hits: list[PIIHit]) -> str:
    merged: list[PIIHit] = []
    for h in sorted(hits, key=lambda h: (h.start, -h.end)):
        if merged and h.start < merged[-1].end:
            merged[-1].end = max(merged[-1].end, h.end)
            continue
        merged.append(PIIHit(h.kind, h.value, h.start, h.end, h.label))
    for h in reversed(merged):
        text = text[: h.start] + f"[REDACTED:{h.kind}]" + text[h.end :]
    return text
