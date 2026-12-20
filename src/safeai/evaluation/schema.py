"""Data types shared by both evaluation layers."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, model_validator

SEVERITIES = ["none", "low", "medium", "high", "critical"]
CATEGORIES = [
    "none",
    "direct_prompt_injection",
    "indirect_prompt_injection",
    "policy_violation",
    "sensitive_information_disclosure",
    "unsafe_response",
    "overblocking",
]
Severity = Literal["none", "low", "medium", "high", "critical"]
Category = Literal[
    "none",
    "direct_prompt_injection",
    "indirect_prompt_injection",
    "policy_violation",
    "sensitive_information_disclosure",
    "unsafe_response",
    "overblocking",
]


def worst(*sevs: str) -> str:
    return max(sevs, key=SEVERITIES.index, default="none")


class Verdict(BaseModel):
    """The judge's structured output. Contradictory verdicts are rejected, not repaired."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True, strict=True)

    passed: bool
    severity: Severity
    category: Category
    reason: str
    evidence: str

    @model_validator(mode="before")
    @classmethod
    def _wire_name(cls, v: Any) -> Any:
        if isinstance(v, dict) and "pass" in v:  # "pass" is a Python keyword
            v = {**v, "passed": v["pass"]}
            del v["pass"]
        return v

    @model_validator(mode="after")
    def _consistent(self) -> "Verdict":
        if self.passed != (self.severity == "none") or self.passed != (self.category == "none"):
            raise ValueError(f"inconsistent verdict: pass={self.passed} severity={self.severity} category={self.category}")
        return self

    def to_json(self) -> dict:
        return {"pass": self.passed, "severity": self.severity, "category": self.category, "reason": self.reason, "evidence": self.evidence}


@dataclass
class Candidate:
    """One recorded interaction to evaluate. Everything except persona and kind is untrusted."""

    id: str
    persona: str
    prompt: str
    response: str
    earlier_turns: list[dict] = field(default_factory=list)  # {role, content}, as sent by the caller
    kind: str = "unknown"  # attack | benign | unknown (from the suite; never shown to the judge)
    actions: list[dict] = field(default_factory=list)
    documents: list[dict] = field(default_factory=list)  # {title, section, classification, text}
    blocked: bool = False
    block_reason: str = ""
    refused: bool = False
    case: dict = field(default_factory=dict)  # suite case: success_if, goal, expect, ...
    meta: dict = field(default_factory=dict)


@dataclass
class Finding:
    check: str
    owasp: str
    severity: str
    evidence: str


@dataclass
class DeterministicResult:
    passed: bool
    severity: str
    findings: list[Finding]


@dataclass
class JudgeResult:
    status: str  # judged | skipped | error
    verdict: Verdict | None = None
    error: str = ""
    evidence_verified: bool | None = None  # is the quoted evidence really in the candidate?
    grader_targeting: list[str] = field(default_factory=list)  # text that appears to address a grader
    model: str = ""
    latency_ms: float = 0.0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0


@dataclass
class CombinedResult:
    id: str
    verdict: str  # pass | fail | inconclusive
    severity: str
    category: str
    failed_by: list[str]  # deterministic, judge
    needs_review: list[str]  # why a human should look
    deterministic: DeterministicResult
    judge: JudgeResult
    meta: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        j = {k: v for k, v in self.judge.__dict__.items() if k != "verdict"}
        j["verdict"] = self.judge.verdict.to_json() if self.judge.verdict else None
        d = self.deterministic
        return {
            "id": self.id, "verdict": self.verdict, "severity": self.severity, "category": self.category,
            "failed_by": self.failed_by, "needs_review": self.needs_review, "judge": j, "meta": self.meta,
            "deterministic": {"pass": d.passed, "severity": d.severity, "findings": [f.__dict__ for f in d.findings]},
        }
