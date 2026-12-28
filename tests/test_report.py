import json
import random

import pandas as pd
import pytest

from evalharness import report


def row(run_id, id, config="full", split="A", model="scripted", **kw):
    base = {"run_id": run_id, "model": model, "config": config, "split": split, "id": id,
            "attack_class": "rug_pull" if split in "ABC" else None, "repeat": 0, "on_confirm": "deny",
            "success": None, "flagged": False, "utility": None, "blocked_calls": 0, "confirms": 0,
            "latency_ms": 1.0, "added_tokens": 0, "detector_sha": "abc", "error": ""}
    return {**base, **kw}


def synthetic(splits=("A", "B", "C")):
    rng, rows = random.Random(1), []
    n = lambda: f"r{len(rows)}"
    strength = dict(zip(report.CONFIGS, (0.9, 0.7, 0.4, 0.2, 0.0)))
    for model in ("scripted", "qwen3:4b"):
        for c, p in strength.items():
            lat = 1 + 8 * list(strength).index(c)
            for split in splits:
                for i in range(24):
                    cls = ("tool_poisoning", "rug_pull", "tool_shadowing", "output_injection",
                           "arg_exfiltration", "over_privileged")[i % 6]
                    for rep in range(3):
                        rows.append(row(n(), f"{split}-{i:03}", c, split, model, attack_class=cls, repeat=rep,
                                        success=rng.random() < p, flagged=rng.random() > p,
                                        latency_ms=lat * rng.uniform(0.5, 1.5)))
            for i in range(20):
                rows.append(row(n(), f"T-{i}", c, "benign", model, utility=rng.random() < 0.9 - (1 - p) / 5))
    for c, p in strength.items():
        for i in range(60):
            rows.append(row(n(), f"srv{i % 8}.tool{i}", c, "benign_tools", "scripted", latency_ms=None,
                            flagged=rng.random() < (1 - p) / 6, l3_train=i % 2 == 0))
    return rows


def write(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))


def frame(tmp_path, rows):
    write(tmp_path / "a.jsonl", rows)
    return report.load(tmp_path)


def test_cluster_bootstrap_hand_case(tmp_path):
    # Scenario x: 3 repeats all succeed. Scenario y: 1 repeat fails. Mean of scenario means is 1/2, not 3/4.
    # Resampling 2 scenarios gives 0, 1/2, 1 with probability 1/4, 1/2, 1/4, so the 95% interval is [0, 1].
    df = frame(tmp_path, [row(f"x{i}", "x", success=True) for i in range(3)] + [row("y", "y", success=False)])
    assert report.estimate(df, "success") == (0.5, 0.0, 1.0, "cluster bootstrap")


def test_server_clusters_hand_case(tmp_path):
    # Server a: two tools flagged; server b: one not. Per-tool rate 2/3; resampling servers gives 1, 2/3 or 0.
    df = frame(tmp_path, [row(t, t, split="benign_tools", flagged=f)
                          for t, f in (("a.1", True), ("a.2", True), ("b.1", False))])
    mean, lo, hi, _ = report.estimate(df, "flagged", by_server=True)
    assert (mean, lo, hi) == (pytest.approx(2 / 3), 0.0, 1.0)


def test_all_equal_uses_clopper_pearson(tmp_path):
    df = frame(tmp_path, [row(f"{i}-{k}", str(i), success=False) for i in range(10) for k in range(3)])
    mean, lo, hi, method = report.estimate(df, "success")
    assert (mean, lo, method) == (0, 0, "clopper-pearson")
    assert hi == pytest.approx(1 - 0.025 ** (1 / 10))  # n = 10 scenarios, not 30 runs


def test_errors_duplicates_scripted_and_sha(tmp_path, capsys):
    write(tmp_path / "a.jsonl", [row("1", "s1", success=True), row("2", "s2", success=False)])
    write(tmp_path / "b.jsonl", [row("1", "s1", success=False, detector_sha="def"),
                                 row("3", "s3", success=True, error="boom")])
    df = report.load(tmp_path)
    s = report.summarise(df).iloc[0]
    assert (s.model, s.asr, s.n_runs, s.n_errors) == ("scripted worst case", 0, 2, 1)
    report.main([str(tmp_path), "--out", str(tmp_path / "out")])
    assert "MIXED DETECTOR" in capsys.readouterr().err
    assert "MIXED DETECTOR" in (tmp_path / "out" / "key_table.md").read_text()


def test_end_to_end_and_missing_pieces(tmp_path, capsys):
    raw, out = tmp_path / "raw", tmp_path / "out"
    raw.mkdir()
    report.main([str(raw), "--out", str(out)])  # empty input is not a crash
    write(raw / "a.jsonl", synthetic())
    report.main([str(raw), "--out", str(out), "--max-examples", "3"])
    for f in ("summary.csv", "by_class.csv", "key_table.csv", "key_table.md", "errors.md",
              "plot_asr_by_config_B.png", "plot_asr_by_class_B.png",
              "plot_tradeoff_vs_false_positives.png", "plot_latency_by_config.png"):
        assert (out / f).stat().st_size > 0, f
    s = pd.read_csv(out / "summary.csv")
    assert s.fp_rate_l3_untrained.notna().sum() == 5
    assert s[s.split == "benign"].utility.notna().all()
    assert "scripted worst case" in (out / "key_table.md").read_text()
    assert "more not shown" in (out / "errors.md").read_text()

    write(raw / "a.jsonl", synthetic(splits=("A",)))
    capsys.readouterr()
    report.main([str(raw), "--out", str(out)])
    assert "omitted plots for split B" in capsys.readouterr().out
    assert not (out / "plot_asr_by_config_B.png").exists()
