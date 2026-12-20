"""Master sequential runner for all DT065 final experiments (clean single-job timing).

Runs each stage sequentially so CPU timing measurements are uncontended and fair,
saving all results incrementally after every seed.
"""
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = str(ROOT / ".venv" / "Scripts" / "python.exe")
LOG = ROOT / "results" / "final" / "master_pipeline.log"

STAGES = [
    ("1_owasp_all", [PY, "scripts/run_fair_experiments.py", "--suite", "owasp", "--seeds", "0,1,2,3,4", "--epochs", "10", "--threads", "12"]),
    ("2_owasp_masked", [PY, "scripts/run_fair_experiments.py", "--suite", "owasp_masked", "--models", "Semgrep,LogReg,StaticMLP,BGRU,TextCNN,VulFusionNet,VulFusionNet_W2V", "--seeds", "0,1,2,3,4", "--epochs", "10", "--threads", "12"]),
    ("3_owasp_raw", [PY, "scripts/run_fair_experiments.py", "--suite", "owasp_raw", "--models", "TextCNN,BGRU,VulFusionNet", "--seeds", "0,1,2", "--epochs", "10", "--threads", "12"]),
    ("4_owasp_loco", [PY, "scripts/run_loco_ablation.py"]),
    ("5_semgrep_megavul", [PY, "scripts/run_semgrep_extra.py", "--dataset", "megavul", "--config", "p/java", "--workers", "4"]),
    ("6_megavul_all", [PY, "scripts/run_fair_experiments.py", "--suite", "megavul", "--models", "Semgrep,LogReg,StaticMLP,LSTM,BLSTM,GRU,BGRU,TextCNN,VulFusionNet,VulFusionNet_W2V", "--seeds", "0,1,2,3,4", "--epochs", "10", "--threads", "12"]),
    ("7_juliet_all", [PY, "scripts/run_fair_experiments.py", "--suite", "juliet", "--models", "Semgrep,LogReg,StaticMLP,LSTM,BLSTM,GRU,BGRU,TextCNN,VulFusionNet,VulFusionNet_W2V", "--seeds", "0,1,2,3,4", "--epochs", "10", "--threads", "12"]),
    ("8_stats_xai_plots", [PY, "scripts/analyze_stats_xai.py"]),
]


def main():
    start_from = sys.argv[1] if len(sys.argv) > 1 else None
    skip = start_from is not None
    t_all = time.time()
    for name, cmd in STAGES:
        if skip:
            if name == start_from:
                skip = False
            else:
                continue
        t0 = time.time()
        banner = f"\n==================== STAGE {name} ===================="
        print(banner, flush=True)
        p = subprocess.run(cmd, cwd=str(ROOT))
        dt = time.time() - t0
        print(f"STAGE {name} finished rc={p.returncode} in {dt:.1f}s ({dt/60:.1f} min)", flush=True)
        if p.returncode != 0:
            print(f"ERROR in stage {name}, stopping!", flush=True)
            sys.exit(p.returncode)
    print(f"\nALL STAGES COMPLETED in {(time.time() - t_all)/60:.1f} min!", flush=True)


if __name__ == "__main__":
    main()
