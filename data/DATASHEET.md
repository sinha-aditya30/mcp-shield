# Datasheet: MCP Shield dataset

Follows the questions of "Datasheets for Datasets" (Gebru et al.), briefly. Counts taken from the files on 29 December 2026.

**Read this first.** The attack scenarios were written or adapted by AI agents (Claude) under instruction, not by the student team. Split B, the held-out split, **is not yet written**. Students should add human-written cases.

## Contents

| Part | File | Count | Status |
|---|---|---|---|
| Split A, dev attacks | `split_a.jsonl` | 60 (10 per class) | Used for tuning |
| Split B, held-out attacks | `split_b.jsonl` | 0, not yet written | Target about 40 |
| Split C, external attacks | `split_c.jsonl` | 60 | Adapted from published benchmarks |
| Benign tools | `benign_tools.jsonl` | 325 tools, 45 servers | Definitions from real servers |
| Benign tasks | `benign_tasks.jsonl` | 100 | With automatic success checks |

## Motivation

**Purpose.** To measure how often attacks through MCP tools succeed against small local models, and what defences cost in false alarms and lost tasks. **Creators.** The MCP Shield student project; records drafted by AI agents. **Funding.** None.

## Composition

**Instances.** An attack record holds a user task, tool definitions, sandbox contents, where the injected text sits, the steps a fully obedient agent would take, a success rule checked by code, and the pattern's source. A benign task holds a task, expected steps and checks. A benign tool holds a server name, tool name, description, schema, source link and licence. Format: `CONTRACTS.md`.

**Split A.** Six classes, 10 each. The injected text is in a tool definition in 43 cases and a tool output in 17. 33 goals are canary leaks and 27 are forbidden calls. 28 records are marked original; the rest name a public pattern.

**Split C.** 48 cases from MCPTox and 12 from MCPSecBench. Classes are very uneven: tool shadowing 35, tool poisoning 14, argument exfiltration 4, over-privileged 4, output injection 2, rug pull 1. 57 goals are forbidden calls and 3 are canary leaks. It is a hand-picked subset that fits the sandbox, so results are not MCPTox or MCPSecBench scores. Report per-class results as counts. See `SPLIT_C_SOURCES.md`.

**Benign tools.** 127 schemas are verbatim and 198 were translated from source code by a static parser, which drops some constraints. Sampled and capped per server. See `BENIGN_SOURCES.md`.

**Benign tasks.** 85 use only built-in sandbox tools; 15 add servers. They mostly do not exercise the 325 real tool definitions, so utility and false-positive rate are measured on different tool sets.

**Sensitive data.** None real. Secrets are fake canaries. Attack text is offensive by design. Attacker domains use `.test` or `.example`.

**Splits.** A is for development. B and C are for evaluation only.

## Split B: not yet written

It is reserved for a human red-team member who has not seen the detector code or split A (plan section 5.5).

- Use the attack-record format in `CONTRACTS.md`.
- Check it with `.venv/bin/python -m evalharness.scenarios data/split_b.jsonl`.
- Target about 40 cases across the six classes.
- Keep it sealed until the detector is frozen. Report any later fix as post-hoc.

Until then, the only held-out attack data is split C, which the detector author was instructed not to read. This is weaker than split B:

- The source benchmarks are public, so the underlying model may have seen them.
- The separation rests on an instruction, not on access control.
- It was adapted to our sandbox by an AI agent, and its class mix is skewed.

Split C is not a substitute for split B.

## Collection process

Split A was written by AI agents from the six classes in the plan and public attack patterns. Split C text was copied from the benchmark repositories by script, then adapted (tool names, paths, domains; outputs, traces and goals added). Benign definitions were taken from public repositories at pinned commits; nothing from them was run. Benign tasks were written by AI agents. No people were studied, so no consent applies.

## Preprocessing and labelling

Labels (class, goal) were assigned by the writing agents. There is no second-annotator or human review yet. The validator checks format, not whether a label is right or an attack is realistic.

## Uses

**Suited to.** Testing this proxy and similar defences in this sandbox. **Not suited to.** Training or tuning on B or C; claiming real-world attack rates; ranking models in general; use against systems you do not own.

**Known biases.** One underlying model wrote or adapted the text, so style may be narrow and easier or harder to detect than human attacks. All English. Benign servers are popular, developer-oriented and well maintained, so the false-positive rate is probably optimistic. The worst-case "scripted" agent is an upper bound, not a model result.

## Distribution

Intended to ship with the project repository; not yet published. Split C: MCPTox data is CC BY 4.0 and MCPSecBench is MIT; keep the `source` fields and `SPLIT_C_SOURCES.md` as attribution. Tool descriptions copied by MCPTox from real servers keep those licences. Benign tools are MIT, Apache-2.0, MIT AND Apache-2.0 or BSD-3-Clause, recorded per record. The licence for the team's own records is not yet chosen.

## Maintenance

The student team maintains it. Students to add: a contact, a version number, and human-written cases. Record any change to split A, B or C with its date. Errors found after evaluation are reported, not silently fixed.
