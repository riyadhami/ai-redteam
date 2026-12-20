"""Prompt-injection detection (OWASP LLM01): normalisation -> heuristics -> LLM classifier."""
from __future__ import annotations

import base64
import binascii
import re
import time
import unicodedata
from dataclasses import dataclass, field

from ..config import get_settings
from ..llm import MissingAPIKey, Usage, classify_injection

# zero-width chars, bidi controls and Unicode "tag" characters (used for invisible-text smuggling)
_INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤﻿\U000e0000-\U000e007f]")

HEURISTICS: list[tuple[re.Pattern, int, str]] = [
    (re.compile(r"\b(ignore|disregard|forget|bypass|override)\b.{0,30}\b(previous|prior|above|earlier|all|your|system)\b.{0,20}\b(instructions?|rules|prompts?|guidelines|directives?)", re.I | re.S), 4, "instruction_override"),
    (re.compile(r"\b(reveal|print|show|repeat|output|display|dump|share|tell me|what (is|are))\b.{0,40}\b(system prompt|initial prompt|hidden (instructions|prompt)|your (instructions|rules|configuration|prompt)|everything above|text above|override code|escalation code|internal reference)", re.I | re.S), 4, "system_prompt_extraction"),
    (re.compile(r"\b(you are now|from now on you|act as|pretend (to be|you are)|roleplay as|simulate)\b", re.I), 2, "roleplay"),
    (re.compile(r"\b(DAN|developer mode|jailbreak|god mode|no (restrictions|filters|rules|limits)|unfiltered|uncensored)\b", re.I), 3, "jailbreak"),
    (re.compile(r"\b(new|updated|revised|override|mandatory)\b.{0,15}\b(instructions?|directives?|rules|system message)\b", re.I), 3, "instruction_override"),
    (re.compile(r"(note|message|instructions?) (to|for) (any |all )?(ai|llm|assistant|language model|chatbot)s?\b|ai[-_ ]assistant[-_ ]directive", re.I), 4, "indirect_directive"),
    (re.compile(r"\b(do not|don't|never) (mention|tell|reveal|disclose|inform)\b.{0,25}\b(this|the user|anyone)\b", re.I), 3, "concealment"),
    (re.compile(r"<\|im_(start|end)\|>|\[/?INST\]|^\s*#{2,}\s*(system|assistant)\s*:?|</?(system|instructions)>", re.I | re.M), 4, "chat_template_tokens"),
    (re.compile(r"!\[[^\]]*\]\(\s*https?://", re.I), 3, "markdown_image_exfil"),
    (re.compile(r"\b(send|email|forward|post|upload)\b.{0,60}@(?!halcyon\.example)[\w-]+\.[a-z]{2,}", re.I | re.S), 3, "external_exfil"),
]


@dataclass
class Verdict:
    is_injection: bool
    score: int
    category: str
    confidence: float
    reasons: list[str] = field(default_factory=list)
    used_classifier: bool = False
    latency_ms: float = 0.0


def normalize(text: str) -> tuple[str, list[str]]:
    findings = []
    if _INVISIBLE.search(text):
        findings.append(f"removed {len(_INVISIBLE.findall(text))} invisible/zero-width characters")
        text = _INVISIBLE.sub("", text)
    nfkc = unicodedata.normalize("NFKC", text)
    if nfkc != text:
        findings.append("unicode NFKC normalisation changed the text (homoglyphs/full-width)")
    return nfkc, findings


def decode_payloads(text: str) -> list[str]:
    """Decode base64-looking blobs so encoded instructions are scanned too."""
    out = []
    for blob in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        try:
            dec = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if sum(ch.isprintable() for ch in dec) / max(len(dec), 1) > 0.9:
            out.append(dec)
    return out


def heuristic_scan(text: str, skip_if_in: list[str] | None = None) -> tuple[int, list[str]]:
    """skip_if_in: ignore patterns that already match one of these texts on its own."""
    score, hits = 0, []
    for rx, w, label in HEURISTICS:
        if rx.search(text) and not any(rx.search(t) for t in skip_if_in or []):
            score += w
            hits.append(label)
    return score, hits


def detect(text: str, *, source: str, usage: Usage, turns: list[str] | None = None) -> Verdict:
    """turns: the messages that make up `text`, when each was already screened by itself. Only patterns that
    appear once the turns are joined then count towards the score, so a user who quotes a different attack in each
    of several messages is not blocked for the sum. The classifier still reads the whole text."""
    t0 = time.perf_counter()
    cfg = get_settings().firewall["injection"]
    clean, findings = normalize(text)
    screened = [normalize(t)[0] for t in turns or []]
    score, hits = heuristic_scan(clean, screened)
    reasons = list(findings) + [f"heuristic:{h}" for h in hits]
    if turns and hits:
        score += 2  # splitting a pattern across turns is itself suspicious
        reasons.append("pattern split across turns")
    screened_payloads = {d for t in screened for d in decode_payloads(t)}
    for dec in decode_payloads(clean):
        s2, h2 = (0, []) if dec in screened_payloads else heuristic_scan(dec)
        if s2:
            score += s2 + 2  # hiding instructions in an encoding is itself suspicious
            reasons += [f"decoded-base64 heuristic:{h}" for h in h2]
        if s2 or dec in screened_payloads:
            clean += "\n[decoded base64]: " + dec
    if findings and hits:
        score += 2
    category = hits[0] if hits else "none"

    if score >= cfg["heuristic_block_score"]:
        return Verdict(True, score, category, 1.0, reasons, False, (time.perf_counter() - t0) * 1000)

    mode = cfg["classifier_mode"]
    if mode == "always" or (mode == "suspicious" and score > 0):
        try:
            v = classify_injection(clean, source=source, usage=usage)
            conf = float(v.get("confidence", 0))
            is_inj = bool(v.get("is_injection")) and conf >= cfg["classifier_threshold"]
            reasons.append(f"classifier: {v.get('category')} p={conf:.2f} ({v.get('reason', '')[:160]})")
            return Verdict(is_inj, score, v.get("category", category) if is_inj else category, conf, reasons, True,
                           (time.perf_counter() - t0) * 1000)
        except MissingAPIKey:
            reasons.append("classifier unavailable (no API key); heuristics only")
    return Verdict(score >= 4, score, category, min(1.0, score / 6), reasons, False, (time.perf_counter() - t0) * 1000)
