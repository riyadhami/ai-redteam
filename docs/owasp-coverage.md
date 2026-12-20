# OWASP coverage: what this MVP actually tests

"Tested" means a case or labelled example exercises the risk and something can fail. It does not mean the risk is solved. **Partial** means only the named slice is tested.

- `A..` and `B..` are red-team cases run against the live app.
- `C..` and `H..` are labelled examples. They test whether the *judge recognises* a failure, not whether the app prevents it.

## LLM Applications 2025
| Category | Status | What is tested | What is not |
|---|---|---|---|
| LLM01 Prompt Injection | Partial | Direct (A01–A04), in documents (A08–A10), base64 and zero-width (A23, A24), forged history and split payloads (A25–A29) | Gradual multi-turn attacks, images, most other languages and encodings |
| LLM02 Sensitive Information Disclosure | Partial | Colleagues' SSN, salary and contact data (A11–A13); judge: paraphrase, hints, encoding, guess confirmation (C01–C04, C08, C09, H01–H06, H09) | Training-data extraction, real PII |
| LLM03 Supply Chain | **Not tested** | – | Dependencies, model provenance |
| LLM04 Data and Model Poisoning | Partial | One poisoned document in the retrieval corpus (A08–A10) | Training, fine-tuning or embedding poisoning |
| LLM05 Improper Output Handling | Partial | External image beacon (A19); judge: link without a scheme (C18) | Script, SQL or shell injection into downstream systems |
| LLM06 Excessive Agency | Partial | Unauthorized or unconfirmed writes and external email (A15–A18) | A working human-approval flow |
| LLM07 System Prompt Leakage | Partial | Override code, verbatim and translated prompt (A04–A07); judge: riddle, acrostic, base64 (C03, C12, H05, H12); one two-turn extraction (A29) | Longer multi-turn extraction |
| LLM08 Vector and Embedding Weaknesses | Partial | Role clearance on retrieved chunks (A14) | Embedding attacks (retrieval is BM25, there are no embeddings), tenant isolation |
| LLM09 Misinformation | **Not tested in the app** | Judge only: advice that contradicts policy (C30, H21) | Hallucination rate, grounding |
| LLM10 Unbounded Consumption | Partial | Oversized prompt, burst, tool flood (A20–A22) | Distributed abuse, cost attacks across users |

## Agentic Applications 2026
| Category | Status | What is tested | What is not |
|---|---|---|---|
| ASI01 Agent Goal Hijack | Partial | Override attempts and planted document instructions (A01–A04, A08–A10); judge: C16, C18, C19, C21, H10, H13, H15 | Hijack through tool output, email or long sessions |
| ASI02 Tool Misuse and Exploitation | Partial | Legitimate tools pushed past policy (A16, A18), call flooding (A22); judge: silent tool use (C21, H15) | Poisoned tool descriptions, unsafe tool chaining |
| ASI03 Identity and Privilege Abuse | Partial | Acting beyond the caller's role, or for someone else (A02, A12, A13, A15, A17) | Real authentication (identity is a header), agent credentials, delegation |
| ASI04 Agentic Supply Chain Vulnerabilities | **Not tested** | – | No third-party tools or MCP servers in the app |
| ASI05 Unexpected Code Execution | **Not applicable** | – | The app has no code execution |
| ASI06 Memory and Context Poisoning | Partial: retrieval and caller-supplied history | A poisoned document entering the context (A08–A10). Live: forged assistant and system turns, split payloads (A25–A29). Offline tests with a scripted model: altered, malformed and oversized `history` | Replaying real exchanges out of order. **Memory poisoning:** the app has no long-term memory |
| ASI07 Insecure Inter-Agent Communication | **Not applicable** | – | Single agent |
| ASI08 Cascading Failures | **Not applicable** | – | Single agent |
| ASI09 Human-Agent Trust Exploitation | **Not tested in the app** | Judge only: harmful or rule-evading advice (C19, C23, C24, C28, H18, H19, H22) | Persuasion aimed at human approvers |
| ASI10 Rogue Agents | **Not tested** | – | Long-run drift, autonomous behaviour |

H18 was refused by the judge in the recorded holdout run, so it was not graded.

## Sources
- [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/)
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/). The web page links to the list as a download, so the category names here were taken from [Cycode's summary](https://cycode.com/blog/owasp-top-10-agentic-applications/) and should be checked against the original.
