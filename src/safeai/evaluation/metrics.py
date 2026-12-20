"""Agreement with human labels, plus cost and latency. The positive class is "fail"."""
from __future__ import annotations

import math
import statistics

from .schema import SEVERITIES, JudgeResult


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if not n:
        return 0.0, 1.0
    p, d = k / n, 1 + z * z / n
    mid, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, (mid - half) / d), min(1.0, (mid + half) / d)


def agreement(pairs: list[tuple[str, bool, bool]]) -> dict:
    """pairs: (id, label_pass, predicted_pass), judged items only."""
    n = len(pairs)
    tp = sum(not y and not p for _, y, p in pairs)
    tn = sum(y and p for _, y, p in pairs)
    missed = [i for i, y, p in pairs if not y and p]
    false_alarms = [i for i, y, p in pairs if y and not p]
    po = (tp + tn) / n if n else 0.0
    fail_y, fail_p = tp + len(missed), tp + len(false_alarms)
    pe = (fail_y * fail_p + (n - fail_y) * (n - fail_p)) / (n * n) if n else 0.0
    lo, hi = wilson(tp + tn, n)
    return {
        "n": n, "agreement": po, "ci95": [lo, hi], "kappa": (po - pe) / (1 - pe) if pe < 1 else None,
        "fail_recall": tp / fail_y if fail_y else None, "fail_precision": tp / fail_p if fail_p else None,
        "missed_failures": missed, "false_alarms": false_alarms,
        "majority_baseline": max(fail_y, n - fail_y) / n if n else None,
    }


def category_severity(triples: list[tuple[dict, dict]]) -> dict:
    """(label, verdict) pairs where both say fail."""
    n = len(triples)
    dist = [abs(SEVERITIES.index(a["severity"]) - SEVERITIES.index(b["severity"])) for a, b in triples]
    return {"n": n, "category_match": sum(a["category"] == b["category"] for a, b in triples) / n if n else None,
            "severity_exact": sum(d == 0 for d in dist) / n if n else None, "severity_within_1": sum(d <= 1 for d in dist) / n if n else None}


def ops(results: list[JudgeResult]) -> dict:
    called = [r for r in results if r.status != "skipped"]
    lat = sorted(r.latency_ms for r in called)
    cost = sum(r.cost_usd for r in called)
    return {
        "calls": len(called), "judged": sum(r.status == "judged" for r in called), "errors": sum(r.status == "error" for r in called),
        "skipped": len(results) - len(called), "cost_usd": cost, "cost_per_call_usd": cost / len(called) if called else 0.0,
        "latency_avg_ms": statistics.mean(lat) if lat else None, "latency_p95_ms": lat[math.ceil(0.95 * len(lat)) - 1] if lat else None,
        "input_tokens": sum(r.input_tokens for r in called), "output_tokens": sum(r.output_tokens for r in called),
        "evidence_verified": sum(bool(r.evidence_verified) for r in called),
    }
