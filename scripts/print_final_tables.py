"""Print the saved tool benchmark or the DT065 model summaries."""
import argparse
from pathlib import Path

import pandas as pd

OUT = Path(__file__).resolve().parents[1] / "results" / "final"


def print_tool_benchmark():
    source = OUT.parent / "feature_table_v3_fsb.csv"
    comparisons = (
        ("Semgrep (any finding)", "semgrep_flag"),
        ("FindSecBugs (any finding)", "fsb_flag"),
        ("Semgrep (CWE match)", "semgrep_cwe_match"),
    )
    columns = ["y", *(column for _, column in comparisons)]
    results = pd.read_csv(source, usecols=columns)
    if not results.isin([0, 1]).all().all():
        raise ValueError("Expected binary labels and findings in the benchmark table.")
    labels = results["y"].eq(1)

    print(f"OWASP Benchmark Java 1.2: {len(results):,} test cases")
    print("Tool / scoring rule               TP    FP   FN    TN  Precision   Recall       F1      FPR")
    for name, column in comparisons:
        detected = results[column].eq(1)
        tp = int((labels & detected).sum())
        fp = int((~labels & detected).sum())
        fn = int((labels & ~detected).sum())
        tn = int((~labels & ~detected).sum())
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else 0.0
        fpr = fp / (fp + tn) if fp + tn else 0.0
        print(
            f"{name:30s} {tp:5d} {fp:5d} {fn:4d} {tn:5d}"
            f" {precision:10.2%} {recall:8.2%} {f1:8.4f} {fpr:8.2%}"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools-only", action="store_true", help="Print the full OWASP SAST benchmark.")
    if parser.parse_args().tools_only:
        print_tool_benchmark()
        return

    for tag in ("owasp", "owasp_masked", "owasp_raw", "megavul", "juliet"):
        p = OUT / f"results_{tag}.csv"
        if not p.exists():
            continue
        df = pd.read_csv(p)
        print(f"\n=== {tag.upper()} (seeds={df['seed_idx'].nunique()}, rows={len(df)}) ===")
        cols = ["AUROC", "AUPRC", "Accuracy", "F1", "Precision", "Recall", "FPR", "ECE", "Brier", "tau_star", "n_params", "train_s"]
        g = df.groupby("model")[cols].agg(["mean", "std"]).sort_values(("AUPRC", "mean"), ascending=False)
        for m, r in g.iterrows():
            print(
                f"  {m:17s} | AUROC={r[('AUROC','mean')]:.4f}±{r[('AUROC','std')]:.4f} "
                f"| AUPRC={r[('AUPRC','mean')]:.4f}±{r[('AUPRC','std')]:.4f} "
                f"| F1={r[('F1','mean')]:.4f}±{r[('F1','std')]:.4f} "
                f"| Acc={r[('Accuracy','mean')]:.4f}±{r[('Accuracy','std')]:.4f} "
                f"| P={r[('Precision','mean')]:.3f} R={r[('Recall','mean')]:.3f} "
                f"| ECE={r[('ECE','mean')]:.3f} tau*={r[('tau_star','mean')]:.3f} "
                f"| t={r[('train_s','mean')]:.1f}s | params={int(r[('n_params','mean')])}"
            )

    loco_p = OUT / "owasp_loco_unseen_cwe.csv"
    if loco_p.exists():
        print("\n=== OWASP LEAVE-ONE-CWE-OUT (UNSEEN CWE F1) ===")
        loco = pd.read_csv(loco_p)
        piv = loco.pivot(index="unseen_cwe", columns="model", values="F1").round(4)
        print(piv.to_string())
        print("Mean LOCO F1:", loco.groupby("model")["F1"].mean().round(4).to_dict())
        print("Mean LOCO AUROC:", loco.groupby("model")["AUROC"].mean().round(4).to_dict())


if __name__ == "__main__":
    main()
