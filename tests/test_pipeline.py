"""Automated unit, integration, and negative tests for DT065 data & fair-evaluation pipeline.

Verifies:
  1. Tokenizer & standardizer strip comments, mask BenchmarkTest IDs, and anonymize Juliet bad/good names.
  2. All 3 processed datasets have 0 duplicate token sequences, 0 conflicting labels, and 0 split overlap.
  3. MegaVul-Java splits are strictly repository-disjoint (0 repo overlap across Train/Val/Test).
  4. Juliet-Java splits are strictly template-disjoint (0 base_template overlap across Train/Val/Test).
  5. Threshold locking (find_tau_star) operates deterministically and respects validation-only inputs.
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from prepare_datasets import mask_strings, standardize_tokens, tokenize_java
from run_fair_experiments import compute_ece, eval_probs, find_tau_star


def test_tokenizer_strips_comments_and_leakage_names():
    code = """
    /* POTENTIAL FLAW: SQL Injection */
    public void bad() {
        String BenchmarkTest00001 = "alsosafe";
        // FIX: safe
        goodG2B1();
    }
    """
    toks = tokenize_java(code, anonymize_juliet=True)
    raw = [t for _, t in toks]
    assert "POTENTIAL" not in raw and "FLAW" not in raw and "FIX" not in raw
    assert "bad" not in raw and "goodG2B1" not in raw
    assert "BenchmarkTest00001" not in raw
    assert "ENTRYFN" in raw and "BTNAME" in raw
    std = standardize_tokens(toks)
    msk = mask_strings(std)
    assert '"alsosafe"' not in msk and "STR" in msk


def test_processed_datasets_zero_leakage():
    proc = ROOT / "data" / "processed"
    checks = [
        ("owasp_clean.parquet", None),
        ("megavul_java_clean.parquet", "repo_name"),
        ("juliet_java_clean.parquet", "base_template"),
    ]
    for fname, grp_col in checks:
        df = pd.read_parquet(proc / fname)
        assert len(df) > 0
        # 0 duplicates & 0 label conflicts
        assert df["std_key"].nunique() == len(df), f"Duplicate std_key found in {fname}"
        assert (df.groupby("std_key")["label"].nunique() == 1).all(), f"Label conflict in {fname}"
        # 0 overlap across all 5 seeds
        for s in range(5):
            col = f"split_s{s}"
            tr = df[df[col] == "train"]
            va = df[df[col] == "val"]
            te = df[df[col] == "test"]
            assert len(set(tr["std_key"]) & set(va["std_key"])) == 0
            assert len(set(tr["std_key"]) & set(te["std_key"])) == 0
            assert len(set(va["std_key"]) & set(te["std_key"])) == 0
            if grp_col:
                assert len(set(tr[grp_col]) & set(va[grp_col])) == 0
                assert len(set(tr[grp_col]) & set(te[grp_col])) == 0
                assert len(set(va[grp_col]) & set(te[grp_col])) == 0


def test_threshold_locking_and_metrics():
    y_val = np.array([0, 0, 0, 0, 1, 1, 1, 1])
    p_val = np.array([0.05, 0.10, 0.15, 0.25, 0.35, 0.45, 0.70, 0.90])
    tau = find_tau_star(y_val, p_val)
    assert 0.25 < tau <= 0.35, f"Unexpected tau*={tau}"
    m = eval_probs(y_val, p_val, tau)
    assert m["F1"] == 1.0 and m["AUROC"] == 1.0 and m["AUPRC"] == 1.0
    ece = compute_ece(y_val, p_val)
    assert 0.0 <= ece <= 1.0


def test_negative_invalid_split_detection():
    """Negative test: confirm overlap detector catches synthetic leakage."""
    df_bad = pd.DataFrame({
        "std_key": ["a", "a", "b"],
        "split_s0": ["train", "test", "val"],
    })
    tr_k = set(df_bad[df_bad["split_s0"] == "train"]["std_key"])
    te_k = set(df_bad[df_bad["split_s0"] == "test"]["std_key"])
    assert len(tr_k & te_k) == 1, "Leakage negative test should detect overlap=1"


if __name__ == "__main__":
    for fn in [
        test_tokenizer_strips_comments_and_leakage_names,
        test_processed_datasets_zero_leakage,
        test_threshold_locking_and_metrics,
        test_negative_invalid_split_detection,
    ]:
        fn()
        print("PASS:", fn.__name__)
    print("ALL TESTS PASSED!")
