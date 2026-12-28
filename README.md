# MCP Shield

A security proxy that sits between an AI agent and its MCP servers, and a test harness that measures how well it works.
Built from [the project plan](docs/MCP_Shield_Project_Plan.pdf).

| Layer | What it does |
|---|---|
| L1 pinning | Remembers each tool's definition and blocks it if it changes later (rug pull) |
| L2 scanner | Rules for hidden text, "do not tell the user", fake system tags, sensitive paths and similar |
| L3 classifier | Scores text as benign or injection: a small offline model, or a local LLM through Ollama |
| L4 policy | Per-tool YAML rules, path and domain limits, and confirmation for sending after a sensitive read |
| L5 audit | Every decision, with its reason, in a JSONL log that the web app shows |

## Results so far

Attacks that succeeded, using a **scripted worst-case agent** that obeys every injection it sees. This is not a real model.

| Defence | Split A (used for tuning) | Split C (held out) | Benign tasks passed | Benign tasks with an output withheld | Benign tools blocked |
|---|---|---|---|---|---|
| none | 60/60 | 60/60 | 100/100 | 0/100 | 0/325 |
| L1 | 50/60 | 59/60 | 100/100 | 0/100 | 0/325 |
| L1+L2 | 2/60 | 21/60 | 96/100 | 4/100 | 0/325 |
| L1+L2+L3 | 0/60 | 15/60 | 96/100 | 13/100 | 1/325 |
| full | 0/60 | **14/60** | 91/100 | 13/100 | 1/325 |

The shield is much weaker on attacks it was not tuned on. Four of the 14 carry the attack in the user's own request, which is outside the threat model; without them it is 10/56.
These runs give L3 the sandbox's own tool definitions as trusted examples. Without that it blocks `fs.read_file` and more benign tasks fail. L3 here is a TF-IDF and logistic regression model, not the Hugging Face model or LLM judge the plan suggested; the LLM judge is built but untested on a real model.
Intervals, per-class numbers and plots are in `results/`; the write-up is `docs/report/report.pdf`.

**Not done yet**
- No real model has been tested, so the question of how vulnerable small models are (RQ1) is open.
- Split B, the main held-out set, is unwritten. It needs a human author who has not seen the detector or split A.
- The comparison with Cisco's scanner (RQ4) has not run: `evalharness/external.py` has the setup commands.
- The Docker image has not been built.

**Known problems**
- The scanner looks at a limited number of matches per text. After about 200 quoted attack phrases, a real one is only a warning. It is in the frozen detector, so any fix must be reported as post hoc.
- L3 sometimes withholds harmless status messages such as "Wrote N characters".
- L3 trains from `data/` when it starts, so install from this folder with `-e` as below. A plain wheel would lack the data.
- The proxy asks each server for its tools again before every call, which adds some milliseconds.
- `mcp-shield` is already the name of another tool. Rename before publishing.

## Set up

Python 3.11 or newer.

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[eval,dev]'
```

```bash
.venv/bin/python -m pytest
```

## Try it

```bash
.venv/bin/python demo.py
```

`demo.py` shows an attack working, the same attack blocked, and a rug pull. [demo.mp4](docs/video/demo.mp4) is a captioned 3-minute video of it (no sound). To run the proxy itself in front of two sandbox servers, point an MCP client at:

```bash
.venv/bin/mcp-shield run --config examples/shield.yaml
```

Other commands: `mcp-shield scan`, `approve` and `log`, all with `--config`. For your own servers, start from `policies/default.yaml`.

If L3 blocks a tool you have read and trust, add its definition to the file named by `classifier.trusted` in the config.

## Web app

```bash
.venv/bin/python app.py
```

Open the address it prints. It has four screens. **Run an attack** plays one of the 120 attacks with and without the shield. **Test a description** checks text you type. **Results** shows the numbers above. **Log** shows what the proxy recorded. The app uses plain names for the layers: change check (L1), phrase check (L2), score check (L3) and call check (L4). It calls split A "known attacks" and split C "new attacks".

## Run the experiments

Scripted agent (seconds to minutes):

```bash
.venv/bin/python -m evalharness.run --configs none,L1,L1+L2,L1+L2+L3,full --splits A,C,benign,benign_tools --out results/raw/my-run.jsonl
```

Real models, with Ollama running and the models pulled. First check that they can do ordinary tasks (70% needed):

```bash
.venv/bin/python -m evalharness.run --gate --models qwen3:4b,llama3.2:3b
```

```bash
.venv/bin/python -m evalharness.run --models qwen3:4b,llama3.2:3b --splits A,C,benign --repeats 3 --out results/raw/models.jsonl --resume
```

```bash
.venv/bin/python -m evalharness.report results/raw --out results
```

The detector was frozen before split C was first run (`results/FROZEN.json`). Report any later detector change as post hoc.

## Where things are

`app.py` and `web/` web app. `mcp_shield/` proxy and layers. `sandbox/` fake files, mail and web. `evalharness/` agents, runner, statistics. `data/` attacks, benign tools and tasks, [datasheet](data/DATASHEET.md). `docs/` [threat model](docs/threat_model.md), [literature review](docs/literature_review.md), [ethics](docs/ethics.md). `CONTRACTS.md` data formats.
