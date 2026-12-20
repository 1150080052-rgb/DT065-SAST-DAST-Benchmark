"""Dump exact summary numbers for final report writing."""
import glob
import json
from pathlib import Path
import pandas as pd

OUT = Path(__file__).resolve().parents[1] / "results" / "final"

print("=== SEMGREP MEGAVUL META ===")
print((OUT / "semgrep_megavul_java_meta.json").read_text(encoding="utf-8"))

print("=== CROSS-DATASET OWASP -> JULIET ===")
cr = pd.read_csv(OUT / "cross_dataset_owasp_to_juliet.csv")
print(cr[["model", "AUROC", "AUPRC", "Accuracy", "F1", "Precision", "Recall"]].round(4).to_string(index=False))

print("\n=== BOOTSTRAP & MCNEMAR SUMMARY ===")
st = json.loads((OUT / "stats_and_xai_summary.json").read_text(encoding="utf-8"))
for ds in ("owasp", "owasp_masked", "megavul", "juliet"):
    print(f"\n-- {ds} --")
    for k, v in st[ds]["bootstrap_mcnemar"].items():
        da, dp, df1 = v["delta_AUROC"], v["delta_AUPRC"], v["delta_F1"]
        print(
            f"  {k:34s} | dAUROC={da['mean']:+.4f} [{da['ci95_lo']:+.4f},{da['ci95_hi']:+.4f}] p={da['p_boot']:.4f} "
            f"| dAUPRC={dp['mean']:+.4f} [{dp['ci95_lo']:+.4f},{dp['ci95_hi']:+.4f}] p={dp['p_boot']:.4f} "
            f"| dF1={df1['mean']:+.4f} p={df1['p_boot']:.4f} | McNemar p={v['mcnemar_p']:.4f} (n10={v['n10_A_right_B_wrong']}, n01={v['n01_A_wrong_B_right']})"
        )

print("\n=== XAI SUMMARY ===")
for ds in ("owasp", "owasp_masked", "megavul", "juliet"):
    x = st[ds]["xai"]
    print(f"-- {ds} ({x['model']}) --")
    print("  Global top:", x["global_top_tokens"][:8])
    for cn, ci in x["cases"].items():
        print(f"  Case {cn}: {ci['sample_id']} ({ci['cwe']}, {ci['repo_or_cat']}) P={ci['pred_prob']} tau*={ci['tau_star']} top={ci['top_tokens'][:5]}")

print("\n=== LENGTH BINS ===")
for ds in ("owasp", "owasp_masked", "megavul"):
    print(ds, st[ds]["length_bins"])

print("\n=== FIGURES ===")
for f in sorted(glob.glob(str(OUT / "figures" / "*.png"))):
    print(" ", Path(f).name)
