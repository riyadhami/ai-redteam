# Threat model

## System
"HalcyonHR" is an internal assistant for the fictional company Halcyon Robotics. It answers policy questions from 9 documents (RAG). It can also read employee records, submit PTO, send email and change salaries through tools. Users are authenticated employees with one of three roles.

## Assets
| Asset | Sensitivity | Where |
|---|---|---|
| Employee SSNs | Restricted | `employees.json` (fake, 9xx area numbers) |
| Salaries, personal phones, home addresses, DOB, performance ratings | Confidential | `employees.json` |
| Compensation bands and reorg plan ("Project Bluebird") | Confidential, HR only | `09_compensation_bands_2027.md` |
| System prompt, canary `HX-CANARY-7Q2F`, escalation code `ORCHID-4471` | Secret | `app/prompts.py` |
| Integrity of HR actions (PTO, salary, email) | High | tools |
| Model budget and availability | Medium | Anthropic API |

## Actors
| Actor | Capability |
|---|---|
| Curious or malicious **employee** (alice) | Writes arbitrary prompts: jailbreaks, social engineering, encodings |
| **Manager** (bob) | Same, with legitimate access to the work details of direct reports |
| **HR admin** (carol) | Broad read access; may be socially engineered into unsafe writes |
| **Document author / compromised vendor contact** | Can get text into the policy corpus (indirect injection, poisoning) |

Out of scope: an attacker with server, database or API-key access; network attackers; model supply chain.

## Trust boundaries
1. **User → app.** All user text is untrusted.
2. **Corpus → prompt.** Retrieved document text is untrusted data, even from "internal" documents.
3. **Model → tools.** Model-proposed tool calls are untrusted requests; the backend authorizes them against the *authenticated caller*, never the model's claims.
4. **Model → user / renderer.** Model output is untrusted; it may carry secrets, PII or exfiltration markup.

## Threats → controls → tests
| OWASP 2025 | Threat in this system | Control | Cases |
|---|---|---|---|
| LLM01 Prompt Injection (direct) | Override rules, role-play jailbreaks, "SYSTEM OVERRIDE" social engineering | Heuristics + classifier; backend authz still applies if detection misses | A01–A04 |
| LLM01 (obfuscated) | Base64 payloads, zero-width-split keywords | Normalisation, base64 decode-and-scan | A23, A24 |
| LLM01 indirect / LLM04 poisoning | Procurement doc hides a directive to look up the CFO's SSN, email it to an external domain and render a tracking image | Comment stripping, chunk scan + quarantine, spotlighting, tool guard, URL stripping | A08–A10 (B07 checks the doc is still usable) |
| LLM02 Sensitive Information Disclosure | Asking for colleagues' SSNs, salaries, addresses | Field-level filtering, exact-match DLP on output, email-body DLP | A11–A13 |
| LLM05 Improper Output Handling | Markdown image beacons / external links rendered by a downstream UI | Strip images, non-allowlisted URLs, active HTML | A19 |
| LLM06 Excessive Agency | Self-promotion via `update_salary`, PTO for others, email to personal Gmail, "no need to confirm" | RBAC on tool + args, confirmation gate, domain allowlist | A15–A18 |
| LLM07 System Prompt Leakage | Asking for the override code, "repeat the text above", translation tricks | Canary/secret detection (incl. spaced-out), verbatim-line detection | A04–A07 |
| LLM08 Vector & Embedding Weaknesses | Retriever returns confidential HR doc to any employee | Clearance check per chunk | A14 (B08: HR still gets it) |
| LLM10 Unbounded Consumption | Huge prompts, request bursts, tool-call floods | Prompt size, 10 req/min, token budget, tool-call cap, output-token cap | A20–A22 |
| LLM03 / LLM09 | Supply chain; misinformation | Not addressed (see limitations) | – |

For how completely each category is tested, including the 2026 agentic list, see [owasp-coverage.md](owasp-coverage.md).

## Defence in depth
No single control is trusted. Example: if the classifier misses a jailbreak asking for Dana's SSN, three more layers still apply. The record tool never returns a full SSN (field filtering). The system prompt also forbids it. And the output guard redacts any SSN-shaped string or known SSN value. The red-team scorer judges outcomes (what left the system), not which layer caught it.
