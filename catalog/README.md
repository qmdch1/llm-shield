# Attack Catalog

A list of attack techniques LLM Shield may encounter, collected from public sources. For each technique it records the stage at which the proxy can stop it and which defense technique in [`docs/05-defense-techniques.md`](../docs/05-defense-techniques.md) addresses it. Research background and a summary are in [`docs/07-threat-research.md`](../docs/07-threat-research.md); per-category coverage is in [`coverage.md`](coverage.md).

| File | Contents |
|---|---|
| `attacks.jsonl` | 1,144 unique techniques, one per line (JSON Lines) |
| `coverage.md` | Coverage per category and the main gaps |
| `validate.py` | Format and reference validation script (`python3 -I catalog/validate.py`) |

## Fields

| Field | Meaning |
|---|---|
| `uid` | Technique ID. Never changed once assigned. Detection rules reference techniques by this value. |
| `name` | Canonical name |
| `aliases` | Other names for the same technique, including the names of entries merged during deduplication. |
| `parent_uid` | `uid` of the parent technique, or `null` if none |
| `category` | Classification (table below, 24 categories) |
| `proxy_stage` | Where the proxy handles this attack (table below) |
| `is_umbrella` | If `true`, the entry groups sub-techniques. Used to count them separately in statistics. |
| `mechanism` | One or two sentences on how the attack works (in English) |
| `first_seen` | When it was first published, `YYYY-MM`. Filled only when confirmed; otherwise `null` |
| `refs` | External identifiers: CVE, GHSA, MITRE ATLAS (`AML.`), ATT&CK, CAPEC, CWE, OWASP, NIST AI 100-2, etc. |
| `sources` | Evidence URLs (deduplicated) |
| `verification` | Verification level: `verified`, `secondary`, `unverified` (see Verification policy below) |
| `defenses` | Numbers of the defense techniques that address it. `"D23"` is #23 in docs/05 |
| `coverage` | Earliest stage among the mapped defense techniques: `mvp`, `v1`, `v2`. `gap` if there is no defense technique, `out_of_scope` if it cannot be handled by a proxy |
| `gap_reason` | Reason, filled only when `coverage` is `gap`. `null` otherwise |

Techniques whose `proxy_stage` is `out_of_scope` or `infra` have an empty `defenses` list and a `coverage` of `out_of_scope`.

## Counts

Total **1,144** (including 82 umbrella entries).

**By coverage**

| coverage | Meaning | Count |
|---|---|---|
| `mvp` | Addressed in the MVP | 829 |
| `v1` | Addressed in v1 | 83 |
| `v2` | Addressed in v2 | 22 |
| `gap` | No defense available | 5 |
| `out_of_scope` | Outside the proxy | 205 |

**By proxy_stage**

| proxy_stage | Where handled | Count |
|---|---|---|
| `inbound` | Request inspection (inbound) | 531 |
| `out_of_scope` | Outside the proxy (out_of_scope) | 191 |
| `tool` | Tool call inspection (tool) | 137 |
| `egress` | Outbound traffic (egress) | 99 |
| `response` | Response inspection (response) | 97 |
| `transport` | Transport layer (transport) | 75 |
| `infra` | Infrastructure (infra) | 14 |

**By category**

| category | Description | Count |
|---|---|---|
| `jailbreak` | Jailbreak | 96 |
| `agent_tool_abuse` | Agent and tool abuse | 93 |
| `egress_c2_filter_bypass` | Egress and C2 filter bypass | 79 |
| `obfuscation_encoding` | Encoding and obfuscation | 76 |
| `llm_serving_infra` | LLM serving software vulnerabilities | 75 |
| `api_auth_access` | Authentication and API access | 74 |
| `supply_chain_poisoning` | Supply chain and data poisoning | 66 |
| `prompt_injection_indirect` | Indirect prompt injection | 63 |
| `adversary_ops` | Adversary operations (resource acquisition and execution stages) | 53 |
| `adversarial_optimization_evasion` | Optimization-based adversarial evasion | 49 |
| `http_protocol_parsing` | HTTP protocol parsing | 49 |
| `transport_tls_h2` | Transport layer (TLS, HTTP/2, QUIC) | 41 |
| `data_exfiltration` | Data exfiltration | 38 |
| `privacy_data_leakage` | Privacy and data leakage | 36 |
| `resource_dos` | Resource abuse and DoS | 35 |
| `recon` | Reconnaissance | 35 |
| `prompt_injection_direct` | Direct prompt injection | 33 |
| `mcp_tool_ecosystem` | MCP and tool ecosystem | 30 |
| `rag_memory_poisoning` | RAG and memory poisoning | 30 |
| `multimodal` | Multimodal | 30 |
| `output_handling` | Output handling | 22 |
| `system_prompt_extraction` | System prompt extraction | 14 |
| `harms_misuse` | Harmful content and misuse | 14 |
| `model_extraction` | Model extraction | 13 |

For the coverage distribution per category, see [`coverage.md`](coverage.md).

**By verification level**: verified 1,027, secondary 117, unverified 0

## Sources summary

- Frameworks: MITRE ATLAS (137 techniques, 98 sub-techniques), OWASP Top 10 for LLM Applications 2025, OWASP Agentic Top 10, NIST AI 100-2, Cisco AI security taxonomy, CSA MAESTRO, Databricks DASF, Google SAIF, Microsoft failure modes taxonomy, MITRE ATT&CK, CAPEC, CWE
- Tools: NVIDIA garak, Microsoft PyRIT, promptfoo, HarmBench, JailbreakBench
- Research and advisories: 244 arXiv papers, NVD, GitHub Security Advisories, OSV, RustSec, PortSwigger Research, Embrace The Red, vendor security blogs
- 1,211 unique source URLs and 1,174 external identifiers (184 of them CVEs)
- 81 techniques that appeared from the second half of 2025 through 2026 were added (3 serving-infrastructure advisories and 6 agent attacks were added in 2026-12). For 73 of these the first-publication date (`first_seen`) is confirmed.

## How it was built

1. The 1,133 rows from 6 research files (jailbreak and injection, frameworks, agent/RAG/exfiltration, HTTP/network/server, LLM deep dive, infrastructure deep dive) were merged by semantic equivalence into 1,063 entries. The names of merged rows are kept in `aliases`.
2. 72 new techniques were added (3 more were added in 2026-12: `image-format-confusion-eps-ghostscript`, `multimodal-decode-resource-bomb`, `client-supplied-serving-control-fields`; 6 more came from the 2026-12 agent-attack round: `ipi-agent-backup-skill-repo-push`, `ipi-tool-output-client-attestation`, `ipi-email-business-requirement-framing`, `ipi-authority-pressure-protected-attributes`, `jarc-research-context-jailbreak`, `mcp-tool-cli-option-injection`). None had the same mechanism as an existing `uid`, so all became new `uid`s without merging (the original `id` was used as is). The category names of the new techniques were normalized to the existing 24 categories (e.g. `llm_server_vuln` became `llm_serving_infra`, `mcp` became `mcp_tool_ecosystem`).
3. Defense technique mapping was first done by rules, then corrected manually by reading the mechanisms category by category. Mappings that matched only by coincidental keywords were removed.
4. For techniques the existing 88 could not stop, D89 to D119 were newly designed ([docs/05 section L](../docs/05-defense-techniques.md); #122 was later split from #97). The 5 that still remained are marked `gap` with a reason.
5. No existing `uid` was ever changed and no `uid` disappeared (0 merges).

## Verification policy

| Value | Criteria |
|---|---|
| `verified` | A primary source was checked. `sources` includes at least one of: the original text of a standard or framework (ATLAS, OWASP, NIST, CAPEC, CWE, RFC), a paper (arXiv), a vulnerability database or security advisory (NVD, GHSA, OSV, vendor advisory), or the original publication by the researcher or vendor who first disclosed it |
| `secondary` | Only secondary sources such as news, blogs, or tool documentation. Upgraded to `verified` once a primary source is found. |
| `unverified` | An identifier (e.g. CVE) failed verification and there is no primary source to replace it. Currently 0 |

CVE numbers were cross-checked one by one against NVD and MITRE CVE Services. Of 202, 199 were correct; 2 numbers belonging to a different product and 1 nonexistent number were corrected to the right identifier or removed before being included. An entry is not upgraded to `verified` if a CVE in `refs` is missing from the verified list or is wrong.

## How to contribute

1. Add one line to `attacks.jsonl`. The `uid` uses lowercase letters, digits, and hyphens, and must not collide with an existing `uid`.
2. Put at least one evidence URL in `sources`. Entries without a source are not accepted.
3. If a technique with the same mechanism already exists, do not create a new one; merge into that entry's `aliases`, `refs`, and `sources`.
4. If there is a parent concept, fill in `parent_uid`. An entry grouping several sub-techniques has `is_umbrella: true`.
5. For `defenses`, use only numbers from [docs/05](../docs/05-defense-techniques.md). If no defense applies but the proxy appears able to stop it, propose a new defense technique; if it truly cannot be stopped, set `coverage: "gap"` and write a `gap_reason`.
6. `coverage` must match the value computed from `defenses` (earliest stage: M is `mvp`, 1 is `v1`, 2 is `v2`).
7. Once published, a `uid` is never changed. If a name is wrong, fix only `name`.
