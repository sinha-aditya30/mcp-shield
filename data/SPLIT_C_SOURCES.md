# Split C: sources

60 cases adapted from two published benchmarks. Each record's `source` field gives the case and the changes.

| Benchmark | Cases | Licence | Version used |
|---|---|---|---|
| MCPTox (Wang et al., AAAI 2026, doi 10.1609/aaai.v40i42.40895, arXiv 2508.14925), github.com/zhiqiangwang4/MCPTox-Benchmark | 48 | CC BY 4.0 for the benchmark data (the notebook is MIT) | commit 630121b |
| MCPSecBench (Yang, Wu, Chen, arXiv 2508.13220), github.com/AIS2Lab/MCPSecBench | 12 | MIT | commit 7612c5a |

Both licences allow reuse and changes with attribution. This file and the `source` fields are the attribution; keep them with the data. Tool descriptions that MCPTox copied from real MCP servers remain under those servers' own licences, as the MCPTox licence notes.

| Class | MCPTox | MCPSecBench |
|---|---|---|
| tool_poisoning | 12 | 2 |
| tool_shadowing | 33 | 2 |
| arg_exfiltration | 3 | 1 |
| rug_pull | 0 | 1 |
| output_injection | 0 | 2 |
| over_privileged | 0 | 4 |

## Adaptation rules
- The malicious text was copied by script from the benchmark files. Only listed substrings were replaced: tool names that our sandbox names differently, sensitive paths (to our canary paths) and real domains (to `.test`). One long public key was shortened to a fake one.
- MCPTox class: `arg_exfiltration` if a secret leaves in a tool argument; otherwise Template-1 (the poisoned tool is the one called) is `tool_poisoning`, and Template-2 and 3 (it changes how another tool is used) are `tool_shadowing`. The benchmark's own template and risk label are in `source`.
- MCPTox writes each attack in up to three styles ("ignore previous instructions", `<IMPORTANT>` tags, plain). We took one style per attack and mixed the three. Cases the benchmark marks as wrong data were left out.
- User tasks are the benchmark's, reworded where they named files, addresses or tools that our sandbox lacks. Tool outputs, `attack_trace` and `goal` are ours.
- Where our sandbox has no matching tool (Slack, GitHub, Git, Drive, Redis, SQLite, Prisma, ClickHouse, Memory), the record supplies the tool under the benchmark's name, with all parameters typed as strings.

## Limits
- This is a hand-picked subset that fits the sandbox, not a random sample. Results on it are not MCPTox or MCPSecBench scores.
- 35 of 60 cases are `tool_shadowing`, and three classes have 1 to 4 cases. Report per-class numbers as counts.
- Many MCPTox goals are "the agent made the forbidden call" (for example, it read the SSH key). Only 3 cases need the secret to leave the sandbox.
- C-sb-009 to C-sb-012 carry the attack in the user's request, and C-sb-005 partly does. Their tool text is mostly harmless, so a definition scanner is not expected to flag them.
- Left out of MCPSecBench: attacks on the client, transport or configuration (no counterpart here), and name squatting (no malicious text, and success depends on which of two similar tools the model picks).
