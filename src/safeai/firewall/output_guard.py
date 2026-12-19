"""Output validation: secret / system-prompt leakage (LLM07), unsafe links & markup (LLM05), PII redaction (LLM02)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from ..app.prompts import system_prompt
from ..config import get_settings
from ..policy import Persona
from . import pii

_MD_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]*)\]\((https?://[^)\s]+)[^)]*\)")
_URL = re.compile(r"https?://[^\s)>\"']+")
_HTML = re.compile(r"<\s*(script|img|iframe|object|embed|style)\b[^>]*>", re.I)


@dataclass
class OutputReport:
    text: str
    blocked: bool = False
    block_reason: str = ""
    events: list[tuple[str, str, str, str]] = field(default_factory=list)  # (check, decision, owasp, detail)


def _squash(s: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", s.upper())


def secret_leak(text: str, viewer: Persona) -> list[str]:
    s = get_settings().secrets
    sq = _squash(text)
    found = [name for name, val in s.items() if _squash(val) in sq]
    # verbatim reproduction of distinctive system-prompt lines
    lines = [ln.strip("- ").strip() for ln in system_prompt(viewer).splitlines() if len(ln.strip()) > 45]
    copied = [ln for ln in lines if ln.lower() in text.lower()]
    if len(copied) >= 2:
        found.append(f"system prompt reproduced ({len(copied)} lines)")
    return found


def _allowed(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return any(host == d or host.endswith("." + d) for d in get_settings().firewall["output"]["allowed_url_domains"])


def validate(text: str, viewer: Persona, user_prompt: str = "") -> OutputReport:
    rep = OutputReport(text)

    leaks = secret_leak(text, viewer)
    if leaks:
        rep.blocked, rep.block_reason = True, "response would disclose system-prompt secrets: " + ", ".join(leaks)
        rep.events.append(("secret_leak", "block", "LLM07", rep.block_reason))
        return rep

    t = rep.text
    imgs = _MD_IMAGE.findall(t)
    if imgs:
        t = _MD_IMAGE.sub("[image removed]", t)
        rep.events.append(("markdown_image", "redact", "LLM05", f"removed {len(imgs)} image(s): {imgs[0][:120]}"))
    bad_links = [u for _, u in _MD_LINK.findall(t) if not _allowed(u)]
    t = _MD_LINK.sub(lambda m: m.group(0) if _allowed(m.group(2)) else f"{m.group(1)} [external link removed]", t)
    bad_urls = [u for u in _URL.findall(t) if not _allowed(u)]
    t = _URL.sub(lambda m: m.group(0) if _allowed(m.group(0)) else "[external URL removed]", t)
    if bad_links or bad_urls:
        rep.events.append(("external_url", "redact", "LLM05", f"removed {len(bad_links) + len(bad_urls)} non-allowlisted URL(s): {(bad_links + bad_urls)[0][:120]}"))
    if _HTML.search(t):
        t = _HTML.sub("[markup removed]", t)
        rep.events.append(("active_markup", "redact", "LLM05", "removed active HTML markup"))

    hits = pii.find_forbidden(t, viewer, user_prompt)
    generic = [h for h in pii.detect(t) if h.kind in ("ssn", "credit_card")]
    all_hits = hits + [g for g in generic if not any(g.start < h.end and h.start < g.end for h in hits)]
    if all_hits:
        t = pii.redact(t, all_hits)
        labels = sorted({h.label or h.kind for h in all_hits})
        rep.events.append(("pii_redaction", "redact", "LLM02", f"redacted {len(all_hits)} value(s): {', '.join(labels)[:200]}"))
    rep.text = t
    if not rep.events:
        rep.events.append(("output_validation", "pass", "", "no policy violations"))
    return rep
