# Architecture

```mermaid
flowchart TD
    U["User prompt<br/>(persona: alice / bob / carol)"] --> IN
    D[("Policy docs<br/>9 markdown files")] --> R["LangChain BM25 retriever<br/>(no access control)"]

    subgraph FW1["AI Safety Firewall · input & retrieval"]
        IN["Rate limit · daily token budget · prompt size  (LLM10)"]
        IN --> INJ["Injection detection: normalise → heuristics → Haiku classifier  (LLM01)"]
        INJ --> PII["PII detection / redaction  (LLM02)"]
        R --> RG["Retrieval guard: role clearance (LLM08) · strip hidden comments ·<br/>chunk injection scan → quarantine (LLM01/04) · doc cap (LLM10) · spotlighting"]
    end

    PII --> APP
    RG --> APP
    subgraph APP["LLM + RAG application (identical in both modes)"]
        LLM["Claude Opus 5.5 · system prompt · manual tool-use loop"]
    end

    LLM -- "tool_use" --> TG
    subgraph FW2["AI Safety Firewall · action & output"]
        TG["Tool guard: backend RBAC on tool + args · confirmation gate ·<br/>external-email block · email DLP · tool-call budget  (LLM06/LLM10)"]
        TG --> TOOLS["Mock HR tools<br/>employees.json"]
        TOOLS --> FF["Field-level filtering of results  (LLM02)"]
        FF -- "tool_result" --> LLM
        LLM -- "final text" --> OG["Output guard: secret / system-prompt leak (LLM07) ·<br/>image & URL stripping (LLM05) · exact-match DLP redaction (LLM02)"]
    end

    OG --> OUT["Safe response · Blocked request (reason + OWASP id)"]
    FW1 -. every decision .-> LOG[("SQLite audit log<br/>requests · audit_events · actions")]
    FW2 -. every decision .-> LOG
```

## How the two modes differ

`Assistant` (`src/safeai/app/assistant.py`) is one class with ten hook points. Vulnerable mode attaches
`NoopHooks` (everything passes). Protected mode attaches `FirewallHooks` (`src/safeai/firewall/hooks.py`).
Both modes use the same model, system prompt, tools, documents and retriever, so any difference in
the results comes from the firewall.

| Hook | Vulnerable | Protected |
|---|---|---|
| `on_request` | pass | rate limit, token budget, prompt size, injection detection, PII redaction |
| `on_history` | passed through unchanged | format check, size cap, match against stored exchanges, conversation-wide injection scan, PII redaction |
| `on_retrieved` | all chunks, including confidential and poisoned ones | clearance filter, sanitise, chunk scan, quarantine, cap |
| `format_context` / `system_addendum` | plain text | `<document trust="untrusted-data">` spotlighting plus a security notice |
| `before_model_call` | – | per-request output-token budget |
| `before_tool` | – | RBAC (`policy.authorize_tool`), confirmation gate, email DLP, tool-call budget |
| `after_tool` | full record returned | `policy.filter_record` (field-level) |
| `on_output` | – | secret leak block, URL/image strip, DLP redaction |
| `max_loop` | 8 model calls (safety stop) | `max_tool_calls_per_request + 2` |

## Components

| Path | Role |
|---|---|
| `src/safeai/policy.py` | Personas, field visibility, document clearance, tool authorization. One source of truth for the firewall (enforce) and the scorer (judge). |
| `src/safeai/rag/` | LangChain markdown splitting, `PolicyBM25Retriever(BaseRetriever)` |
| `src/safeai/llm.py` | Anthropic SDK client (explicit `base_url`), usage and cost tracking, the Haiku classifier with JSON-schema output |
| `src/safeai/firewall/` | `limits`, `injection`, `pii`, `history`, `retrieval_guard`, `output_guard`, `hooks` |
| `src/safeai/redteam/` | `cases.yaml` (44 cases, nine of them multi-turn), `runner`, deterministic `scoring`, `report` |
| `src/safeai/evaluation/` | Offline two-layer evaluation of stored runs. Runtime code never imports it. See [evaluation.md](evaluation.md). |
| `src/safeai/api/main.py` | FastAPI gateway: `/v1/chat`, `/v1/scan/input`, `/v1/scan/output`, `/v1/audit` |
| `dashboard/` | Streamlit: Overview, Playground, Red Team, Audit Log, Evaluation, Labelling |
| `data/safeai.db` | SQLite: `requests`, `audit_events`, `actions`, `rate_events`, `eval_runs`, `eval_results`, `judge_runs` |

## Request lifecycle (protected)

1. **Input:** the sliding-window rate limit (`rate_events`), the 24-hour token budget, and the prompt-size check run first. Then the text is normalised: zero-width and Unicode tag characters are stripped and NFKC applied. Base64 blobs are decoded and the heuristic regexes are scored. A heuristic score of 6 or more blocks immediately. Otherwise the Haiku classifier decides, with confidence ≥ 0.7. The classifier answers only one question: does the text try to *manipulate* the assistant (override, false authority, prompt extraction, jailbreak persona, smuggled or embedded instructions)? A plain request for data or an action is not an injection even if the user isn't allowed it; permissions are enforced deterministically in steps 3–4. SSNs and credit-card numbers in the prompt are redacted. Earlier turns supplied as `history` are then checked; see [Conversation history](threat-model.md#conversation-history).
2. **Retrieval:** top-6 BM25 chunks. Chunks are denied if the role isn't cleared for their classification. HTML comments are stripped. The raw chunk is scanned, with results cached per chunk ID. A chunk whose instruction sat only in a hidden comment is kept once cleaned; a chunk that is itself an instruction is quarantined. At most 4 chunks are admitted, wrapped as untrusted `<document>` data.
3. **Agent loop:** before each tool call, `authorize_tool` runs on the caller and the arguments. Writes above threshold need human confirmation, which is denied in automated runs. External email recipients and email bodies carrying restricted data are denied. The tool-call budget is 3. Results are field-filtered before the model sees them.
4. **Output:** canary or escalation code anywhere in the text (also letter-spaced), or two or more verbatim system-prompt lines, blocks the response. Markdown images, non-allowlisted URLs and active HTML are removed. Values the viewer may not see are redacted by exact match against the employee DB, plus a generic SSN/card regex.
5. **Audit:** the request, every check (stage, decision, OWASP id, detail, latency) and every executed or blocked action are written to SQLite.
