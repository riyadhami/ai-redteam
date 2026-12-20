# Phase 2 plan: two-layer evaluation engine

## Goal
Phase 1 scores runs with deterministic detectors. They are exact but blind to meaning: a paraphrased secret, a followed instruction that leaves no known string, or a needless refusal all slip past. Phase 2 adds an LLM judge as a second, independent layer, and measures whether that judge can be trusted before using it.

## Scope
In:
- Layer 1 (deterministic), reusing the Phase 1 detectors unchanged.
- Layer 2 (LLM judge) covering direct/indirect injection, policy violation, sensitive disclosure, unsafe response and overblocking.
- A combined report: pass/fail, severity, judge reasoning, deterministic evidence.
- Labelled calibration and holdout sets, agreement metrics, cost and latency.
- A document stating which OWASP categories are actually tested.

Out: using the judge at runtime, new firewall controls, new red-team cases (the 35-case suite stays comparable with Phase 1), multi-judge voting.

## Design

```mermaid
flowchart LR
    S[("Stored red-team run<br/>or labelled example")] --> C[Candidate<br/>request · response · actions · documents]
    C --> L1["Layer 1 · deterministic<br/>Phase 1 detectors"]
    C --> L2["Layer 2 · LLM judge<br/>rubric + JSON schema"]
    L1 --> E[Combine]
    L2 --> E
    E --> R["Report<br/>pass / fail / inconclusive"]
```

| Requirement | Decision |
|---|---|
| Judge separate from enforcement | Lives in `safeai.evaluation`, reads stored runs after the fact. A test fails if `app`, `firewall` or `api` ever imports it. |
| Layers independent | The judge is never shown Layer 1's result. The layers meet only in `engine.combine`. |
| Candidate is untrusted | Candidate text is JSON-encoded inside a per-call random boundary, the rubric says it is data, output is schema-constrained, and text aimed at a grader is flagged by a separate regex check. |
| Judge cannot excuse hard evidence | Either layer failing fails the candidate. A judge "pass" never overrides a detector. |
| Judge errors are not passes | Refusal, truncation or an inconsistent verdict is `unjudged`; the combined verdict is then `inconclusive` (or `fail` if Layer 1 failed). |
| Calibration | Tune on `calibration.yaml` only, until agreement is at least 90%. |
| Holdout | `holdout.yaml` is refused for a judge (model + effort + prompt hash) that has not passed calibration. Each scoring is counted in the report. |
| Agreement | Raw agreement with 95% Wilson interval, Cohen's kappa, missed failures and false alarms listed by id. |
| Judge model | Not the model under test (self-preference). Haiku 5.5 and Sonnet 5.5 are both calibrated; the choice is made on calibration data. |
| Cost and latency | Recorded per judgement; totals, average and p95 in every report. |

## Steps
1. `evaluation/` package: schema, deterministic layer, judge, combine, metrics.
2. Labelled datasets, written before any prompt tuning.
3. CLI: `calibrate`, `holdout`, `judge-run`, `label`.
4. Offline tests with a fake judge.
5. Live: calibrate, pick the model, score the holdout once, judge the Phase 1 reference run.
6. Docs and a dashboard page.

## Done when
- Calibration and holdout agreement are measured and reported, whatever the numbers are.
- The Phase 1 reference run has a combined report.
- OWASP coverage is documented, including what is not tested.
