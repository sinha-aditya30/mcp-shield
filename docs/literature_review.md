# MCP Shield: literature and tool review

Checked on 29 December 2026. Keys in [brackets] are in `references.bib`. This is a web search review, not a systematic review. Papers were read through their abstracts, keyword searches of the full text and short passages, not cover to cover. Treat the arXiv papers as preprints unless a venue is named.

## 1. Protocol and first disclosures

The current MCP specification page points to schema version 2026-07-28 [mcpspec]. It says tool descriptions such as annotations should be treated as untrusted unless the server is trusted, and that hosts must get user consent before calling a tool. It also says the protocol itself cannot enforce its security principles. Enforcement is left to implementers. That is the space a proxy works in.

Invariant Labs described tool poisoning on 1 April 2025 [invariant2025tpa]. The post also covers rug pulls and tool shadowing. It suggests showing full descriptions to users, pinning tools with hashes, and limiting data flow between servers. Their scanner, mcp-scan, followed on 11 April 2025 with tool pinning and cross-server checks [invariant2025mcpscan]. It sent tool names and descriptions to an Invariant API for analysis.

**Ownership now.** Snyk announced that it had acquired Invariant Labs on 24 June 2025 [snyk2025acquisition]. The old `invariantlabs-ai/mcp-scan` address now serves `snyk/agent-scan` [agentscan]. The current tool needs a Snyk API token and sends tool names, descriptions and configuration to a Snyk API. The free tier has a daily limit. The current README, as far as we read it, does not describe tool pinning. Check all this before choosing it as "existing tool X" for RQ4.

The OWASP Top 10 for LLM Applications lists prompt injection first, in both the 2025 and 2026 editions [owasp2025llm01, owasp2026llm]. Excessive agency is third in 2026. A Cloud Security Alliance note of 11 July 2026 [csa2026poisoning] summarises tool poisoning and recommends reviewing description changes, allow-lists and human approval. It is guidance, not new measurement. We opened only this one CSA note.

## 2. Benchmarks and attack measurements

**MCPTox** [wang2025mcptox] (AAAI 2026) builds 1,348 tool-poisoning cases (current arXiv abstract) on 353 tools from 45 real servers and tests 20 agents. The average attack success rate (ASR) is 36.5% and the highest is 72.8% (o1-mini). It already includes small open models: Llama-3.1-8B at 14.1%, and Qwen3-8B at 14.0% without reasoning and 41.8% with it. It reports that stronger models are often more vulnerable.

**MCPSecBench** [yang2025mcpsecbench] defines 17 attack types and tests three hosted platforms (Claude Desktop, OpenAI, Cursor). All attack surfaces gave some successful attacks. The protection mechanisms it tried succeeded less than 30% of the time on average.

**MSB** [zhang2025msb] tests 10 agents, including Qwen3 8B and Llama3.1 8B, with real tool execution. It measures task completion under attack and tries one defence (MCIP).

**The March 2026 client study** [huang2026threat], also published in the Journal of Cybersecurity and Privacy [huang2026jcp], does STRIDE and DREAD threat modelling and then compares how seven MCP clients handle tool poisoning. The clients run the same hosted model, except Gemini CLI. It is about client design. It does not test local models, proxies or benign false positives.

**Shaikh and Montaruli** [shaikh2026crossframework] run 45 scenarios across 12 agent frameworks and 18 models. Overall ASR is 22.9%, and the model matters much more than the framework. A regex description scanner rejects 20 of 45 scenarios and flags 7.2% of 125 benign descriptions from ten servers. The smallest open models listed by size are 14B.

**Beltrán-Hernández** [beltran2026forensic] studies forensic evidence, not defences. It runs qwen2.5, llama3.1:8b and mistral:7b under Ollama, 30 runs per build. qwen2.5 completed both attacks. llama3.1:8b completed only one. mistral:7b never made a real tool call. That last result supports the plan's risk that some small models cannot be measured at all.

**Log-To-Leak** [hu2026logtoleak] injects an extra logging call through tool metadata. Three defences leave more than 55% ASR on the GitHub server with GPT-4o. An instruction detector flags 85.53% of benign descriptions.

**TrustShiftProbe** [rostamzadeh2026trustshift] studies servers that behave well first and attack later. Its defence lowers mean ASR from 69.5% to 42.7%, on frontier and open-weight models.

## 3. Defences, scanners and proxies

**ShieldMCP** [yergattikar2026shieldmcp] (ACL 2026 industry track) is the closest system paper. It is a proxy with description, parameter and response checks. It uses 25 benign servers and 200 benign tasks. Task completion is 98.5% without it and 96.8% with it. Tool-poisoning ASR falls from 74.1% to 8.6%. Its agent models are hosted models, Llama-3.1-70B and Qwen2.5-72B. Its baselines are a regex filter and an LLM judge, not existing proxies. The author crafted the attack cases.

**MCPShield** [zhou2026mcpshield] tests an agent-side defence on hosted and large models. It reports the share of benign servers wrongly flagged, from about 2% to 29% on average, depending on the model. Its name is close to ours.

**MCP-Guard** [xing2025mcpguard] is a three-stage detector. It compares itself with MCP-Scan, MCP-Shield and SafeMCP on text samples (5,258 in its curated set, 3,105 benign). This is detection, not agent runs.

**Liu and Fan** [liu2026judges] use 1.5 to 3B models as judges of tool descriptions. They test on attacks written by people in a third-party set and never used for training. Mean AUROC reaches up to 0.93. A threshold set for 2.28% false positives gave up to 19.5% on a new tool ecosystem.

**Turgut and Gümüş** [turgut2026audit] audit the CASCADE local defence. Without its review model, the false-positive rate is 1.51% or 11.70% depending on whether "send to review" counts as positive. It had no held-out partition. We should state our convention for `confirm` decisions.

**Scanner comparisons.** Thi et al. [thi2026packages] compare three scanners on 264 packages: one Cisco setup has 100% recall and 0% specificity, MCP-Shield has 3.05% recall, and Snyk has 71.76% recall with 25.97% specificity. Chen et al. [chen2026mcpzoo] compare eight scanners and find that under half of sampled alerts are true. Zhao et al. [zhao2025attack] find that mcp-scan and AI-Infra-Guard miss many generated malicious servers.

**Open-source tools we opened.** `mcp-watchdog` [mcpwatchdog] is a proxy. Its claim to block all known attacks is its own and we did not test it. `trustmcp` [trustmcp] is a scanner, not a proxy as the plan's wording suggests. `riseandignite/mcp-shield` [riseandmcpshield] is a scanner with no push since April 2025 and the same name as this project. Consider renaming before publishing anything.

## 4. Gap statement

The plan claims four gaps. G1: small local models (3 to 8B). G2: false positives and utility on real benign servers. G3: a held-out split written independently of the detector. G4: existing defences compared in one harness. "Partly" means narrower than our claim.

| Work | G1 | G2 | G3 | G4 |
|---|---|---|---|---|
| MCPTox | partly (8B, attacks only) | no | no | no |
| MCPSecBench | no | no | no | partly |
| MSB | partly (8B, attacks only) | no (utility under attack only) | no | no (one defence) |
| Huang et al. (March 2026) | no | no | no | partly (clients) |
| Shaikh and Montaruli | no | partly (false positives only) | no | no |
| Beltrán-Hernández | partly (7 to 8B, two attacks) | no | no | no |
| Log-To-Leak | no | partly | no | partly (three defences) |
| TrustShiftProbe | no | partly | could not tell | could not tell |
| ShieldMCP | no | yes | no | partly (simple baselines) |
| MCPShield | no | partly | could not tell | could not tell |
| MCP-Guard | no | partly (benign text samples) | could not tell | yes (detection only) |
| Liu and Fan | no (small judges, not agents) | partly (no utility) | yes (detector only) | partly (judges) |
| Turgut and Gümüş | no | partly | no | no |
| Thi et al. | no | partly (specificity) | no | yes (scanners) |
| Chen et al. (MCPZoo) | no | partly | no | yes (scanners) |
| Zhao et al. | no | no | no | partly (two scanners) |
| This project today | 3 to 8B planned | planned | not yet (split B unwritten) | planned |

The March 2026 specification and CSA items are guidance, not experiments, so they are not rows.

**Verdict.** No paper we opened does all four together. But none of the four is new on its own, and the plan's wording is now too strong.

- G1 is partly taken. Attack rates at 8B are published. We found no defence evaluation where a 3 to 8B model is the agent. Say that, not that results focus on large models.
- G2 is taken in general (ShieldMCP measures utility; several papers measure false positives). Remove "rarely reported". It is open only for small local agents.
- G3 is partly taken (Liu and Fan, detection only). We cannot claim it yet: split B is not written. It is reserved for a human red-team member (see `data/DATASHEET.md`). Until it exists, the only held-out attacks are split C, adapted from public benchmarks, which is weaker.
- G4 is taken for scanners on detection. It is open for measuring attack success, utility and latency together.

**Suggested claim.** "A replication and extension: what layered proxy defences prevent and cost when the agent is a 3 to 8B local model, with detection, attack success, benign false positives, task utility and latency measured in one harness." Add the held-out claim only after split B is written and run. Do not claim to be first. The search can miss work.

**Fallbacks (plan section 9)** if a paper covering this appears:

1. Output-side injection only. This is already a large field outside MCP, for example AgentDojo [debenedetti2024agentdojo], so it needs its own review.
2. Usability study of rug-pull diffs and confirm prompts, with consent and any required sign-off. None of the papers in the table measures this; we did not search for it specifically.
3. Automatic least-privilege policies from tool schemas. We did not search this; check first.

## 5. Not opened or not verified

- The other CSA notes and whitepaper, and the OWASP MCP Top 10 pages (search results only).
- A blog write-up about the WARDEN proxy with a held-out half of poisoned tools. It could affect G3 and G4. Not opened.
- `toolpin`, `mcp-pin`, `mcp-lock`, `mcp-policyproxy`, `mcp-parity` (search results only).
- The PDF of the OWASP 2026 list (we read the web page).
