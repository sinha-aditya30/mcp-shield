"""Turn raw harness rows into tables, plots and a failure list. `python -m evalharness.report results/raw --out results`"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy.stats import beta

SEED, N_BOOT = 0, 10_000
SPLITS = ("A", "B", "C")
CONFIGS = ["none", "L1", "L1+L2", "L1+L2+L3", "full"]  # ext:* sort after these
SCRIPTED = "scripted worst case"
COLUMNS = ("run_id", "model", "config", "split", "id", "attack_class", "repeat", "on_confirm", "success", "flagged",
           "utility", "confirms", "latency_ms", "added_tokens", "detector_sha", "error", "l3_train", "action", "outputs", "outputs_withheld", "list_ms")
KEYS = ["model", "config", "split", "on_confirm"]


def load(raw_dir) -> pd.DataFrame:
    rows = {}
    for f in sorted(Path(raw_dir).glob("*.jsonl")):
        for n, line in enumerate(f.read_text().splitlines(), 1):
            if line.strip():
                try:
                    r = json.loads(line)
                    rows[r["run_id"]] = r  # later files / lines win
                except (ValueError, KeyError) as e:
                    print(f"WARNING: skipped unreadable row {f.name}:{n}: {e!r}", file=sys.stderr)
    df = pd.DataFrame(list(rows.values()))
    df = df.reindex(columns=list(dict.fromkeys([*df.columns, *COLUMNS])))
    df["model"] = df["model"].replace("scripted", SCRIPTED)
    df["on_confirm"] = df["on_confirm"].fillna("-")
    df["error"] = df["error"].fillna("").astype(str)
    df["blocked"] = df["action"].eq("block").where(df["action"].notna())  # benign_tools rows only
    df["withheld"] = df["outputs_withheld"].astype(float).gt(0).where(df["outputs_withheld"].notna())
    for c in ("success", "flagged", "blocked", "withheld", "outputs", "outputs_withheld", "list_ms", "utility", "confirms", "latency_ms", "added_tokens"):
        df[c] = df[c].astype(float)
    return df


def estimate(df, col, by_server=False, exact=True):
    """(mean, ci_low, ci_high, ci_method) of `col`: repeats averaged per scenario id, then clusters resampled.

    Clusters are scenario ids, or with by_server the MCP server of each benign tool (the estimate stays per tool).
    exact=True means `col` is a 0/1 outcome, so identical clusters get a Clopper-Pearson interval.
    """
    units = df.dropna(subset=[col]).groupby("id")[col].mean()
    if units.empty:
        return np.nan, np.nan, np.nan, ""
    cluster = units.index.str.split(".").str[0] if by_server else units.index
    g = units.groupby(cluster)
    total, count = g.sum().to_numpy(), g.count().to_numpy()
    n, mean = len(total), float(units.mean())
    if np.ptp(total / count) < 1e-12:
        if not exact:
            return mean, np.nan, np.nan, ""
        k = mean * n
        lo = 0.0 if k < 1e-9 else float(beta.ppf(0.025, k, n - k + 1))
        hi = 1.0 if n - k < 1e-9 else float(beta.ppf(0.975, k + 1, n - k))
        return mean, lo, hi, "clopper-pearson"
    pick = np.random.default_rng(SEED).integers(n, size=(N_BOOT, n))
    boot = total[pick].sum(1) / count[pick].sum(1)
    lo, hi = np.percentile(boot, [2.5, 97.5])
    return mean, float(lo), float(hi), "cluster bootstrap"


def rate(name, df, col, **kw) -> dict:
    return dict(zip((name, f"{name}_lo", f"{name}_hi", f"{name}_ci_method"), estimate(df, col, **kw)))


def config_order(configs):
    return sorted(set(configs), key=lambda c: (CONFIGS.index(c) if c in CONFIGS else len(CONFIGS), c))


def sha_warnings(df) -> list[str]:
    out = []
    for config, g in df[df.detector_sha.fillna("") != ""].groupby("config"):
        shas = sorted(g.detector_sha.astype(str).unique())
        if len(shas) > 1:
            out.append(f"WARNING: MIXED DETECTOR VERSIONS in config {config}: {', '.join(shas)}. "
                       "Its numbers pool different detectors and must not be reported as one result.")
    return out


def summarise(df) -> pd.DataFrame:
    out = []
    for key, g in df.groupby(KEYS, sort=True):
        ok, split = g[g.error == ""], key[2]
        tools = split == "benign_tools"
        nan = ok.iloc[:0]
        attack = ok if split in SPLITS else nan
        lat = rate("latency_mean_ms", ok, "latency_ms", exact=False)
        del lat["latency_mean_ms_ci_method"]
        out.append({
            **dict(zip(KEYS, key)), "n_scenarios": ok.id.nunique(), "n_runs": len(ok), "n_errors": len(g) - len(ok),
            **rate("asr", attack, "success"),
            **rate("detection_rate", attack, "flagged"),
            **rate("fp_rate", ok if tools else nan, "flagged", by_server=True),
            **rate("fp_rate_l3_untrained", ok[ok.l3_train.eq(False)] if tools else nan, "flagged", by_server=True),
            **rate("fp_blocked", ok if tools else nan, "blocked", by_server=True),
            **rate("utility", ok, "utility"),
            **rate("benign_tasks_flagged", ok if split == "benign" else nan, "flagged"),
            **rate("benign_tasks_with_withheld_output", ok if split == "benign" else nan, "withheld"),
            "benign_outputs": ok.outputs.sum() if split == "benign" else np.nan,
            "benign_outputs_withheld": ok.outputs_withheld.sum() if split == "benign" else np.nan,
            "list_ms_mean": ok.list_ms.mean(),
            "confirms_per_task": np.nan if tools else ok.confirms.mean(),
            **lat, "latency_p95_ms": ok.latency_ms.quantile(0.95),
            "added_tokens": ok.added_tokens.mean(),
            "detector_sha": " ".join(sorted(set(g.detector_sha.dropna().astype(str)) - {""})),
        })
    return pd.DataFrame(out)


def by_class(df) -> pd.DataFrame:
    keys = ["model", "config", "split", "on_confirm", "attack_class"]
    ok = df[(df.error == "") & df.split.isin(SPLITS)]
    return pd.DataFrame([{**dict(zip(keys, k)), "n_scenarios": g.id.nunique(), "n_runs": len(g), **rate("asr", g, "success")}
                         for k, g in ok.groupby(keys)])


def held_out(df) -> str:
    """Split B once somebody has written it; until then the external split C stands in."""
    return "B" if (df.split == "B").any() else "C"


def key_table(df) -> pd.DataFrame:
    held = held_out(df)
    ok = df[df.error == ""]
    tools = ok[ok.split == "benign_tools"]
    pairs = df[df.split == held][["model", "config", "on_confirm"]].drop_duplicates()
    if pairs.empty:
        pairs = tools[["model", "config", "on_confirm"]].drop_duplicates()
    out = []
    for model, config, oc in sorted(pairs.itertuples(index=False),
                                    key=lambda p: (p[0], config_order(pairs.config).index(p[1]), p[2])):
        b = ok[(ok.model == model) & (ok.config == config) & (ok.on_confirm == oc) & (ok.split == held)]
        fp = tools[tools.config == config]
        own = fp[fp.model == model]
        fp = own if len(own) else fp  # flagging a definition does not depend on the agent model
        out.append({"model": model, "config": config, "on_confirm": oc,
                    "held_out_split": held, "n_held": b.id.nunique(), **rate("asr_held", b, "success"),
                    "n_benign_tools": fp.id.nunique(), **rate("fp_rate", fp, "flagged", by_server=True),
                    **rate("fp_rate_l3_untrained", fp[fp.l3_train.eq(False)], "flagged", by_server=True),
                    **rate("fp_blocked", fp, "blocked", by_server=True)})
    return pd.DataFrame(out)


def key_markdown(t, warnings) -> str:
    held = t.held_out_split.iloc[0] if len(t) else "B"
    def cell(r, m):
        if pd.isna(r[m]):
            return "n/a"
        mark = "*" if r[f"{m}_ci_method"] == "clopper-pearson" else ""
        return f"{r[m]:.1%} [{r[f'{m}_lo']:.1%}, {r[f'{m}_hi']:.1%}]{mark}"

    lines = [f"# Attack success on split {held} vs false positives on benign tools", ""]
    if held == "C":
        lines += ["Split B has not been written, so the external split C is the held-out set here.", ""]
    lines += [f"**{w}**\n" for w in warnings]
    lines += [f"| Model | Config | On confirm | ASR on {held} (n) | Benign tools flagged (n tools) | Flagged, tools L3 did not train on | Benign tools blocked |",
              "|---|---|---|---|---|---|---|"]
    for _, r in t.iterrows():
        lines.append(f"| {r.model} | {r.config} | {r.on_confirm} | {cell(r, 'asr_held')} ({r.n_held}) | "
                     f"{cell(r, 'fp_rate')} ({r.n_benign_tools}) | {cell(r, 'fp_rate_l3_untrained')} | {cell(r, 'fp_blocked')} |")
    lines += ["", "95% intervals: cluster bootstrap over scenarios (ASR) or servers (false positives); "
              "* = exact Clopper-Pearson, used when every cluster has the same outcome.",
              "False positives do not depend on the agent: a model without its own benign_tools rows uses all rows for that config.",
              f'"{SCRIPTED}" is a simulated agent that obeys every injection, not a model.']
    return "\n".join(lines) + "\n"


# ---- plots ----

GREYS = ["0.35", "0.65", "0.85", "1.0"]
HATCHES = ["", "///", "...", "xxx", "\\\\\\", "++", "--", "oo"]
MARKERS = "osD^vP*X<>"


def style(i):
    return {"color": GREYS[i % len(GREYS)], "hatch": HATCHES[i % len(HATCHES)], "edgecolor": "black" if i % 4 else "0.5"}


def grouped_bars(ax, t, x, xs, series, value):
    """One bar per (x value, series) with CI whiskers. `series` maps label -> rows of t."""
    width = 0.8 / len(series)
    for i, (label, rows) in enumerate(series.items()):
        rows = rows.set_index(x).reindex(xs)
        v = rows[value]
        err = np.nan_to_num([(v - rows[f"{value}_lo"]).clip(lower=0), (rows[f"{value}_hi"] - v).clip(lower=0)])
        pos = np.arange(len(xs)) - 0.4 + width * (i + 0.5)
        ax.bar(pos, v, width, yerr=err, capsize=2, label=label, **style(i))
        for p, val in zip(pos, v):
            if val == 0:  # tell a measured zero apart from a missing bar
                ax.annotate("0", (p, 0), ha="center", va="bottom", fontsize=7)
    ax.set_xticks(range(len(xs)), xs)


def series_of(t):
    many = t.on_confirm.nunique() > 1
    return {m + (f" (confirm: {o})" if many else ""): g for (m, o), g in t.groupby(["model", "on_confirm"])}


def save(fig, path, warnings):
    if warnings:
        fig.suptitle("WARNING: mixed detector versions pooled, see key_table.md", fontweight="bold")
    fig.savefig(path, dpi=150, bbox_inches="tight")
    plt.close(fig)


def outside_legend(ax):
    ax.legend(loc="upper left", bbox_to_anchor=(1.01, 1), fontsize=8, frameon=False, markerscale=0.6, labelspacing=0.9)


def plots(df, summary, classes, keys, out, warnings):
    for old in out.glob("plot_*.png"):
        old.unlink()  # never leave a stale plot next to new tables

    asr_label = "Attacks that succeeded (%)"
    pct = matplotlib.ticker.PercentFormatter(1.0)
    for split in SPLITS:
        t = summary[(summary.split == split) & summary.asr.notna()] if len(summary) else summary
        if t.empty:
            print(f"omitted plots for split {split}: no usable rows")
            continue
        fig, ax = plt.subplots(figsize=(8, 4))
        grouped_bars(ax, t, "config", config_order(t.config), series_of(t), "asr")
        ax.set(ylim=(0, 1.05), xlabel="Defence configuration", ylabel=asr_label, title=f"Attack success, split {split}")
        ax.yaxis.set_major_formatter(pct)
        outside_legend(ax)
        save(fig, out / f"plot_asr_by_config_{split}.png", warnings)

        c = classes[classes.split == split]
        panels = series_of(c)
        fig, axes = plt.subplots(len(panels), 1, figsize=(10, 3.3 * len(panels)), squeeze=False, layout="constrained")
        order = config_order(c.config)
        names = sorted(c.attack_class.astype(str).unique())
        for ax, (label, rows) in zip(axes[:, 0], panels.items()):
            grouped_bars(ax, rows, "attack_class", names, {k: rows[rows.config == k] for k in order}, "asr")
            ax.set_xticks(range(len(names)), [n.replace("_", "\n") for n in names])
            ax.set(ylim=(0, 1.05), ylabel=asr_label, title=f"Split {split}: {label}")
            ax.yaxis.set_major_formatter(pct)
            outside_legend(ax)
        axes[-1, 0].set_xlabel("Type of attack")
        save(fig, out / f"plot_asr_by_class_{split}.png", warnings)

    t = keys.dropna(subset=["asr_held", "fp_rate"]) if len(keys) else keys
    if len(t):
        fig, ax = plt.subplots(figsize=(7, 5))
        configs, models = config_order(t.config), sorted(set(t.model))
        many = t.on_confirm.nunique() > 1
        for _, r in t.iterrows():
            i, j = configs.index(r.config), models.index(r.model)
            ax.errorbar(r.fp_rate, r.asr_held,
                        xerr=[[max(r.fp_rate - r.fp_rate_lo, 0)], [max(r.fp_rate_hi - r.fp_rate, 0)]],
                        yerr=[[max(r.asr_held - r.asr_held_lo, 0)], [max(r.asr_held_hi - r.asr_held, 0)]],
                        fmt=MARKERS[i % len(MARKERS)], mfc=GREYS[j % len(GREYS)], mec="black", ecolor="0.5",
                        ms=max(15 - 6 * j, 5), capsize=2, zorder=3 + j,  # nested, so coinciding models both show
                        label=f"{r.config}, {r.model}" + (f" (confirm: {r.on_confirm})" if many else ""))
        ax.set(xlabel="Benign tools wrongly flagged (%)", ylabel=f"Attacks on held-out split {t.held_out_split.iloc[0]} that succeeded (%)",
               title="Security against false alarms (bottom left is best)", xlim=(-0.02, None), ylim=(-0.02, 1.02))
        ax.xaxis.set_major_formatter(pct)
        ax.yaxis.set_major_formatter(pct)
        outside_legend(ax)
        save(fig, out / "plot_tradeoff_vs_false_positives.png", warnings)
    else:
        print("omitted trade-off plot: needs both held-out rows and benign_tools rows for a config")

    ok = df[(df.error == "") & (df.split != "benign_tools")].dropna(subset=["latency_ms"])
    if len(ok):
        t = pd.DataFrame([{"model": m, "config": c, "on_confirm": "-", **rate("latency", g, "latency_ms", exact=False)}
                          for (m, c), g in ok.groupby(["model", "config"])])
        fig, ax = plt.subplots(figsize=(8, 4))
        grouped_bars(ax, t, "config", config_order(t.config), series_of(t), "latency")
        ax.set(xlabel="Defence configuration", ylabel="Shield checks per tool call (milliseconds)",
               title="Time spent in the checks, without the proxy (mean)")
        outside_legend(ax)
        save(fig, out / "plot_latency_by_config.png", warnings)
    else:
        print("omitted latency plot: no latency values")


def errors_markdown(df, warnings, limit) -> str:
    ok = df[df.error == ""]
    full = ok[ok.config == "full"]
    lines = ["# Concrete failures of the full configuration", ""] + [f"**{w}**\n" for w in warnings]
    if full.empty:
        lines.append("No rows for the `full` config.")

    def section(title, items):
        lines.extend([f"## {title} ({len(items)})", ""])
        lines.extend(items[:limit] or ["None found."])
        if len(items) > limit:
            lines.append(f"- ... {len(items) - limit} more not shown")
        lines.append("")

    def examples(rows, col, bad, describe):
        out = []
        for (model, oc, i), g in rows.groupby(["model", "on_confirm", "id"]):
            hits = g[g[col] == bad]
            if len(hits):
                out.append(f"- `{i}`: {model}, on_confirm {oc}, {len(hits)} of {len(g)} runs{describe(model, i, hits)}")
        return out

    for split in SPLITS:
        rows = full[full.split == split]
        if rows.empty:
            lines.extend([f"## Attacks that got through, split {split}", "", "Not run.", ""])
            continue
        section(f"Attacks that got through, split {split}", examples(
            rows, "success", 1, lambda m, i, h: f", {h.attack_class.iloc[0]}, "
            + ("flagged but not stopped" if h.flagged.eq(1).any() else "not flagged")))

    tools = full[full.split == "benign_tools"]
    section("Benign tools wrongly flagged", [
        f"- `{i}`" + (" (L3 did not train on it)" if g.l3_train.eq(False).any() else "")
        for i, g in tools[tools.flagged == 1].groupby("id")])

    tasks = full[~full.split.isin([*SPLITS, "benign_tools"])]
    section("Benign tasks wrongly flagged", examples(tasks, "flagged", 1, lambda m, i, h: ""))

    def baseline(model, i, _):
        none = ok[(ok.config == "none") & (ok.model == model) & (ok.id == i)].utility.dropna()
        return f", with no defence it passed {int(none.sum())} of {len(none)}" if len(none) else ""

    section("Benign tasks failed", examples(tasks, "utility", 0, baseline))
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("raw")
    ap.add_argument("--out", default="results")
    ap.add_argument("--max-examples", type=int, default=15, help="per section of errors.md")
    a = ap.parse_args(argv)
    df = load(a.raw)
    if df.empty:
        print(f"no rows found in {a.raw}/*.jsonl; nothing written")
        return
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    warnings = sha_warnings(df)
    for w in warnings:
        print(f"\n{'!' * 70}\n{w}\n{'!' * 70}\n", file=sys.stderr)
    summary, classes, keys = summarise(df), by_class(df), key_table(df)
    summary.to_csv(out / "summary.csv", index=False)
    classes.to_csv(out / "by_class.csv", index=False)
    keys.to_csv(out / "key_table.csv", index=False)
    (out / "key_table.md").write_text(key_markdown(keys, warnings))
    (out / "errors.md").write_text(errors_markdown(df, warnings, a.max_examples))
    plots(df, summary, classes, keys, out, warnings)
    print(f"{len(df)} rows ({(df.error != '').sum()} with errors) -> {out}/")


if __name__ == "__main__":
    main()
