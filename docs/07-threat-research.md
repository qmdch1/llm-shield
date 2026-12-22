# 07. Threat Research Summary

We collected attack techniques the proxy may encounter from public sources and built a catalog (as of 2026-12). The full list is in [`catalog/attacks.jsonl`](../catalog/attacks.jsonl); field descriptions and the verification policy are in [`catalog/README.md`](../catalog/README.md), and per-category coverage status is in [`catalog/coverage.md`](../catalog/coverage.md).

## Results

| Criterion | Count |
|---|---|
| Raw collected (including duplicates) | 1,214 |
| After merging semantically identical entries | **1,144** |
| Excluding umbrella (parent grouping) entries | 1,062 |
| Can be blocked or detected by the proxy | **934** |
| In a location the proxy can see, but no countermeasure exists | 5 |
| Fundamentally invisible to the proxy (training data poisoning, model backdoors, GPU hardware, etc.) | 205 |

The 1,214 raw rows consist of 1,133 previously collected rows, 72 rows from new research covering the second half of 2025 through 2026, 3 rows from the 2026-12 serving-infrastructure advisory research, and 6 rows from the 2026-12 agent-attack round. None of the 81 new entries overlapped in mechanism with existing entries, so all were kept as separate techniques. The 3 serving-infrastructure entries are image format confusion (EPS→Ghostscript), multimodal decode resource bombs, and client-supplied distributed-serving control fields. The 6 from the agent-attack round are five prompt-injection and jailbreak framings (a backup-skill repository push, a forged client attestation in tool output, a business requirement in an email, authority pressure on protected attributes, a research-context jailbreak) and command-line option injection through MCP tool arguments.

**By processing location** (excluding the 205 outside the proxy)

| Location | Count |
|---|---|
| Request inspection (inbound) | 531 |
| Tool call inspection | 137 |
| Outbound communication (egress) | 99 |
| Response inspection | 92 |
| Transport layer (TLS/HTTP) | 75 |

**By response stage**

| Earliest response | Count |
|---|---|
| MVP | 829 |
| v1 | 83 |
| v2 | 22 |
| No response (gap) | 5 |

**Largest areas**: jailbreaks 96, agent/tool abuse 93, egress/C2 filter evasion 79, encoding/obfuscation 76, LLM serving software vulnerabilities 75, authentication/API access 74, supply chain and data poisoning 66, indirect prompt injection 63

While mapping the catalog, we found attacks that the existing 88 defense techniques could not stop, so we added 31 more (#89~#119). See [section L of docs/05](05-defense-techniques.md). The reasons for the 5 that still remain are written up in [`catalog/coverage.md`](../catalog/coverage.md). We later added #120 (upstream refusal-integrity probe), which addresses the risk of a tampered model, such as an abliterated one (Heretic), being served upstream, bringing the total to 120 defense techniques; `refusal-direction-ablation` moved from `out_of_scope` to `mvp` (mvp 639, out_of_scope 205). In 2026-12, #45, #56, #75, #116 and #117 were implemented, moving 41 more attacks to `mvp` (mvp 680, v1 221, v2 27). A second round implemented #91, #106 and the terminal-control part of #96, and corrected the stage of 15 already-implemented defenses, moving 133 more attacks to `mvp` (mvp 813, v1 88, v2 27). A third round implemented the dangerous-code part of #96, moving 5 more (mvp 818, v1 83, v2 27). A fifth round implemented the format part of #25 (media accepted with magic-byte checks): the EPS-as-PNG decoder attack moved to `mvp`, while #25 was dropped from four multimodal attacks (steganography, adversarial perturbation, image scaling, multimodal triggers) because format checks without re-encoding do not stop them, so they stay `v2` (mvp 819, v1 83, v2 26). A sixth round implemented media inspection inside Shield: #26 (OCR of images, scanned document pages and metadata), #100 (re-encoding and resizing of every image) and #101 (speech-to-text of audio, not video) moved to `mvp`, and #25 now also covers files (PDF, Office, OpenDocument, RTF, text). Typographic text, steganography, image scaling and multimodal triggers moved to `mvp` (mvp 822, v1 83, v2 23). Adversarial image and audio perturbation rows lost #26 / #100 / #101 because OCR and re-encoding only weaken them, and `cross-modal-payload-splitting` lost #26 and #101 (the extracted text is a separate segment, so combined payloads are not joined): they stay at their earlier stage. Video was split off as #121 (frame-sampled OCR and audio-track transcription, v2; video is refused today), so `video-overlay-manipulation` and `video-multiframe-jailbreak` stay `v2`, bringing the total to 121 defense techniques. The location counts and the "blocked or detected" total above were corrected to the validator's numbers. The 2026-12 agent-attack round implemented the package-name part of #97 and split the trust of URLs and domains in responses into #122 (v2), bringing the total to 122 defense techniques; `package-hallucination-slopsquatting` moved to `mvp` (mvp 823, v1 83, v2 22), and the six attacks added in that round are all `mvp` (mvp 829).

## Sources

- Frameworks: MITRE ATLAS (137 techniques, 98 sub-techniques), OWASP Top 10 for LLM Applications 2025, OWASP Agentic Top 10, NIST AI 100-2, Cisco AI security taxonomy, CSA MAESTRO, Databricks DASF, Google SAIF, Microsoft failure modes taxonomy
- Tools: NVIDIA garak, Microsoft PyRIT, promptfoo, HarmBench, JailbreakBench
- Research and blogs: 244 arXiv papers, Embrace The Red, PortSwigger Research, MITRE ATT&CK (TA0010, TA0011), NVD, GitHub Security Advisories

## Verification

CVE numbers were checked one by one against NVD and MITRE CVE Services. Of 202, 199 were correct; the remaining 3 (2 numbers belonging to a different product, 1 nonexistent number) were corrected and incorporated. Each entry has a `verification` value that distinguishes those confirmed against a primary source (`verified`, 1,027) from those with only secondary sources (`secondary`, 117). The criteria are in [`catalog/README.md`](../catalog/README.md).

## Remaining Research Areas

Lakera and Pillar taxonomies, the promptfoo vulnerability DB, ENISA, gRPC/protobuf parsing attacks, safetensors/GGUF header attacks (partially reflected in the catalog), attacks that paralyze the SOC through alert flooding, and webhook SSRF variants.
