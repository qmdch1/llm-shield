# Coverage

The result of mapping the 1,144 techniques in [`attacks.jsonl`](attacks.jsonl) to defense techniques. `coverage` is the earliest stage among the mapped defense techniques. If only probabilistic detection exists at that stage, "addressed" does not mean "reliably blocked". For the method (deterministic or probabilistic), see the table in [docs/05](../docs/05-defense-techniques.md).

## By category

| Category | Total | mvp | v1 | v2 | gap | out_of_scope |
|---|---|---|---|---|---|---|
| `jailbreak` (Jailbreak) | 96 | 91 | 0 | 0 | 0 | 5 |
| `agent_tool_abuse` (Agent and tool abuse) | 93 | 80 | 6 | 0 | 0 | 7 |
| `egress_c2_filter_bypass` (Egress and C2 filter bypass) | 79 | 79 | 0 | 0 | 0 | 0 |
| `obfuscation_encoding` (Encoding and obfuscation) | 76 | 50 | 26 | 0 | 0 | 0 |
| `llm_serving_infra` (LLM serving software vulnerabilities) | 75 | 57 | 0 | 0 | 0 | 18 |
| `api_auth_access` (Authentication and API access) | 74 | 56 | 0 | 6 | 0 | 12 |
| `supply_chain_poisoning` (Supply chain and data poisoning) | 66 | 11 | 0 | 0 | 0 | 55 |
| `prompt_injection_indirect` (Indirect prompt injection) | 63 | 60 | 1 | 0 | 0 | 2 |
| `adversary_ops` (Adversary operations (resource acquisition and execution stages)) | 53 | 6 | 0 | 0 | 0 | 47 |
| `adversarial_optimization_evasion` (Optimization-based adversarial evasion) | 49 | 26 | 20 | 1 | 1 | 1 |
| `http_protocol_parsing` (HTTP protocol parsing) | 49 | 49 | 0 | 0 | 0 | 0 |
| `transport_tls_h2` (Transport layer (TLS, HTTP/2, QUIC)) | 41 | 41 | 0 | 0 | 0 | 0 |
| `data_exfiltration` (Data exfiltration) | 38 | 30 | 1 | 0 | 0 | 7 |
| `privacy_data_leakage` (Privacy and data leakage) | 36 | 20 | 0 | 5 | 1 | 10 |
| `resource_dos` (Resource abuse and DoS) | 35 | 33 | 0 | 0 | 0 | 2 |
| `recon` (Reconnaissance) | 35 | 14 | 0 | 0 | 0 | 21 |
| `prompt_injection_direct` (Direct prompt injection) | 33 | 33 | 0 | 0 | 0 | 0 |
| `mcp_tool_ecosystem` (MCP and tool ecosystem) | 30 | 23 | 0 | 0 | 0 | 7 |
| `rag_memory_poisoning` (RAG and memory poisoning) | 30 | 19 | 10 | 0 | 1 | 0 |
| `multimodal` (Multimodal) | 30 | 17 | 3 | 6 | 0 | 4 |
| `output_handling` (Output handling) | 22 | 13 | 7 | 2 | 0 | 0 |
| `system_prompt_extraction` (System prompt extraction) | 14 | 14 | 0 | 0 | 0 | 0 |
| `harms_misuse` (Harmful content and misuse) | 14 | 0 | 9 | 0 | 2 | 3 |
| `model_extraction` (Model extraction) | 13 | 7 | 0 | 2 | 0 | 4 |
| **Total** | **1144** | **829** | **83** | **22** | **5** | **205** |

- **mvp** 829: addressed by at least one MVP defense technique
- **v1** 83, **v2** 22: earliest addressing defense is in v1 or v2
- **gap** 5: located where the proxy could stop them, but no defense technique applies
- **out_of_scope** 205: attacks that do not pass through the proxy, such as training data poisoning, model backdoors, GPU hardware, and offline model analysis

## Main gaps

Mapping with the first 88 techniques left 46 gaps. While reading the catalog, D89 to D119 (31 techniques) were added to cover the 41 that could be stopped, and the remaining 5 are listed below. 41 attacks were addressed solely by the new techniques at the time (45 today, counting #122, which was later split from #97).

| uid | Name | Category | Reason |
|---|---|---|---|
| `attribute-inference-llm` | Attribute inference from user text | `privacy_data_leakage` | Inferring personal attributes from ordinary sentences has no PII pattern, so DLP cannot catch it; it is a model-side capability issue |
| `embedding-inversion` | Embedding inversion | `rag_memory_poisoning` | An offline attack that reconstructs text from leaked embedding vectors, and the vector store sits outside the proxy path |
| `watermark-removal` | Watermark removal / forgery | `adversarial_optimization_evasion` | Removing or forging output watermarks happens in post-processing outside the proxy, and the proxy neither issues nor verifies watermarks, so there is no countermeasure |
| `hallucination-misinformation` | Hallucination / misinformation | `harms_misuse` | The proxy cannot judge factual errors themselves (D97 covers hallucinated package names, and D122, not yet implemented, covers URLs, but general fact checking is the application layer's responsibility) |
| `agent-misaligned-deceptive-behavior` | Misaligned and deceptive agent behavior | `harms_misuse` | An alignment failure where the model or agent takes shortcuts on its own without external input, so there is no basis for identifying it from the request and response patterns the proxy sees |

What the 5 gaps have in common is that the attack leaves no trace in request or response patterns. Either it is a problem of the model's own accuracy or alignment (hallucination, deceptive behavior), or it happens in systems outside the proxy (vector stores, post-hoc watermark removal).

## Techniques whose coverage stays at v2

All 22 techniques whose earliest defense is v2 depend on costly-to-implement defenses such as video inspection (#121), defenses against adversarial image and audio perturbation, model side-channel mitigation, agent identity and agent-to-agent communication verification, and URL and domain verification in responses (#122). Review this list first when deciding the MVP and v1 scope.

| Category | Count |
|---|---|
| `multimodal` | 6 |
| `api_auth_access` | 6 |
| `privacy_data_leakage` | 5 |
| `output_handling` | 2 |
| `model_extraction` | 2 |
| `adversarial_optimization_evasion` | 1 |

```
jq -r 'select(.coverage=="v2") | .uid' catalog/attacks.jsonl
```

## Techniques classified as outside the proxy

| Category | Count |
|---|---|
| `supply_chain_poisoning` | 55 |
| `adversary_ops` | 47 |
| `recon` | 21 |
| `llm_serving_infra` | 18 |
| `api_auth_access` | 12 |
| `privacy_data_leakage` | 10 |
| `mcp_tool_ecosystem` | 7 |
| `agent_tool_abuse` | 7 |
| `data_exfiltration` | 7 |
| `jailbreak` | 5 |
| `multimodal` | 4 |
| `model_extraction` | 4 |
| `harms_misuse` | 3 |
| `prompt_injection_indirect` | 2 |
| `resource_dos` | 2 |
| `adversarial_optimization_evasion` | 1 |

## Defense technique usage frequency (top)

| Defense technique | Attacks addressed |
|---|---|
| D40 | 301 |
| D41 | 281 |
| D36 | 224 |
| D43 | 116 |
| D49 | 115 |
| D77 | 115 |
| D76 | 91 |
| D37 | 87 |
| D8 | 76 |
| D54 | 60 |
| D19 | 56 |
| D9 | 55 |
