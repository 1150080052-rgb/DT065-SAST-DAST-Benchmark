"""Run Semgrep (SAST baseline) on cleaned Juliet-Java and MegaVul-Java datasets.

Wraps each cleaned Java method into a minimal compilable-syntax Java class stub
so Semgrep parses every method cleanly, pins `--config p/java --config p/security-audit`
(or `--config p/java` for speed/determinism), and merges `semgrep_flag` and
`semgrep_n_findings` back into the parquet datasets + saves raw JSON logs.
"""
import argparse
import json
import shutil
import subprocess
import time
from collections import Counter
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
PROC = ROOT / "data" / "processed"
OUT = ROOT / "results" / "final"
SEMGREP = ROOT / ".venv" / "Scripts" / "semgrep.exe"


def wrap_java(idx: int, code: str) -> str:
    # Minimal wrapper so tree-sitter / Semgrep Java parser parses method cleanly
    return (
        "import java.io.*; import java.sql.*; import java.security.*; "
        "import javax.crypto.*; import javax.servlet.http.*; import java.util.*;\n"
        f"public class Sample_{idx} {{\n"
        f"{code}\n"
        "}\n"
    )


def scan_dataframe(df: pd.DataFrame, name: str, config: str = "p/java", batch_size: int = 5000, workers: int = 1):
    from concurrent.futures import ThreadPoolExecutor

    tmp_root = ROOT / "data" / "_semgrep_tmp" / name
    if tmp_root.exists():
        shutil.rmtree(tmp_root)
    tmp_root.mkdir(parents=True, exist_ok=True)

    counts = Counter()
    total_findings = 0
    n = len(df)
    n_batches = (n + batch_size - 1) // batch_size
    t_wall0 = time.time()

    def _run_batch(b):
        lo, hi = b * batch_size, min(n, (b + 1) * batch_size)
        bdir = tmp_root / f"b{b}"
        bdir.mkdir(parents=True, exist_ok=True)
        for i in range(lo, hi):
            (bdir / f"Sample_{i}.java").write_text(wrap_java(i, df.iloc[i]["code"]), encoding="utf-8", errors="ignore")
        json_out = OUT / f"semgrep_{name}_b{b}.json"
        cmd = [
            str(SEMGREP), "scan",
            "--config", config,
            "--json", "--output", str(json_out),
            "--no-git-ignore", "--metrics=off",
            "--jobs", "2",
            str(bdir),
        ]
        t0 = time.time()
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="ignore")
        dt = time.time() - t0
        local_counts = Counter()
        n_res = 0
        if json_out.exists():
            data = json.loads(json_out.read_text(encoding="utf-8", errors="ignore"))
            res = data.get("results", [])
            n_res = len(res)
            for item in res:
                fname = Path(item.get("path", "")).stem
                if fname.startswith("Sample_"):
                    idx = int(fname.split("_")[1])
                    local_counts[idx] += 1
        print(f"  [{name}] batch {b+1}/{n_batches} ({lo}-{hi}): findings={n_res}, time={dt:.1f}s, rc={p.returncode}", flush=True)
        shutil.rmtree(bdir, ignore_errors=True)
        return local_counts, n_res

    with ThreadPoolExecutor(max_workers=workers) as ex:
        for lc, nr in ex.map(_run_batch, range(n_batches)):
            counts.update(lc)
            total_findings += nr

    total_time = time.time() - t_wall0
    shutil.rmtree(tmp_root, ignore_errors=True)
    n_find = [counts.get(i, 0) for i in range(n)]
    flag = [1 if c > 0 else 0 for c in n_find]
    df["semgrep_n_findings"] = n_find
    df["semgrep_flag"] = flag
    meta = {
        "dataset": name,
        "config": config,
        "n_samples": n,
        "total_findings": total_findings,
        "flagged_samples": int(sum(flag)),
        "scan_time_s": round(total_time, 2),
        "workers": workers,
    }
    (OUT / f"semgrep_{name}_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"  [{name}] DONE:", meta, flush=True)
    return df


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", choices=["juliet", "megavul", "both"], default="both")
    ap.add_argument("--config", default="p/java")
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args()

    if args.dataset in ("juliet", "both"):
        p = PROC / "juliet_java_clean.parquet"
        df = pd.read_parquet(p)
        df = scan_dataframe(df, "juliet_java", config=args.config, batch_size=1500, workers=args.workers)
        df.to_parquet(p, index=False)

    if args.dataset in ("megavul", "both"):
        p = PROC / "megavul_java_clean.parquet"
        df = pd.read_parquet(p)
        df = scan_dataframe(df, "megavul_java", config=args.config, batch_size=3500, workers=args.workers)
        df.to_parquet(p, index=False)


if __name__ == "__main__":
    main()
