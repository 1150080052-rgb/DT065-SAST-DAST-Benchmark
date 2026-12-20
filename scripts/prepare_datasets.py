"""Prepare cleaned, deduplicated, leak-free Java vulnerability datasets for DT065.

Datasets:
  1. OWASP Benchmark Java 1.2 (2,740 raw -> deduplicated + masked variant)
  2. MegaVul-Java (MSR 2024; 41,949 raw -> conflict-removed, deduplicated, repo-disjoint splits)
  3. NIST SARD Juliet Test Suite for Java v1.3 (10 CWE categories matching OWASP,
     comments stripped, bad/good method names anonymized, deduplicated, template-group splits)

Outputs:
  - data/processed/owasp_clean.parquet
  - data/processed/megavul_java_clean.parquet
  - data/processed/juliet_java_clean.parquet
  - results/final/data_audit_report.json
"""
import csv
import hashlib
import json
import re
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedShuffleSplit

ROOT = Path(__file__).resolve().parents[1]
PROC = ROOT / "data" / "processed"
OUT = ROOT / "results" / "final"
PROC.mkdir(parents=True, exist_ok=True)
OUT.mkdir(parents=True, exist_ok=True)

JAVA_KW = set("""abstract assert boolean break byte case catch char class const continue default do
double else enum extends final finally float for goto if implements import instanceof int interface
long native new package private protected public return short static strictfp super switch
synchronized this throw throws transient try void volatile while true false null var""".split())

TOKEN_RE = re.compile(r'''
    (?P<str>"(?:\\.|[^"\\])*") |
    (?P<chr>'(?:\\.|[^'\\])*') |
    (?P<lc>//[^\n]*) |
    (?P<bc>/\*.*?\*/) |
    (?P<num>\b\d[\w.]*\b) |
    (?P<id>[A-Za-z_$][\w$]*) |
    (?P<op>==|!=|<=|>=|&&|\|\||\+\+|--|\+=|-=|\*=|/=|->|::|[{}()\[\];,.<>=!+\-*/%&|^?:@~])
''', re.S | re.X)

SEEDS = [42, 102, 202, 302, 402]


def tokenize_java(code: str, anonymize_juliet: bool = False):
    toks = []
    for m in TOKEN_RE.finditer(code):
        kind = m.lastgroup
        if kind in ("lc", "bc"):
            continue
        t = m.group(kind)
        if kind == "str":
            t = re.sub(r"BenchmarkTest\d+", "BTNAME", t)
            if anonymize_juliet:
                t = re.sub(r"CWE\d+_[A-Za-z0-9_]+", "CWECLS", t)
            if len(t) > 40:
                t = '"<LONGSTR>"'
        elif kind == "id":
            if re.fullmatch(r"BenchmarkTest\d+", t):
                t = "BTNAME"
            elif anonymize_juliet:
                if re.fullmatch(r"(bad|good\w*|goodG2B\w*|goodB2G\w*|badSource|goodSource\w*|badSink|goodSink\w*)", t):
                    t = "ENTRYFN"
                elif re.match(r"CWE\d+_", t):
                    t = "CWECLS"
        toks.append((kind, t))
    out, i = [], 0
    while i < len(toks):
        if toks[i][0] == "id" and toks[i][1] in ("java", "javax", "org"):
            j, parts = i, [toks[i][1]]
            while j + 2 < len(toks) and toks[j + 1][1] == "." and toks[j + 2][0] == "id":
                parts.append(toks[j + 2][1])
                j += 2
            out.append(("qid", ".".join(parts)))
            i = j + 1
        else:
            out.append(toks[i])
            i += 1
    return out


def standardize_tokens(toks):
    var_map, fun_map, out = {}, {}, []
    for i, (kind, t) in enumerate(toks):
        if kind == "id" and t not in JAVA_KW and t not in ("BTNAME", "ENTRYFN", "CWECLS") and t[0].islower():
            prev = toks[i - 1][1] if i else ""
            nxt = toks[i + 1][1] if i + 1 < len(toks) else ""
            if prev == ".":
                out.append(t)
            elif nxt == "(":
                fun_map.setdefault(t, f"FUN{len(fun_map) + 1}")
                out.append(fun_map[t])
            else:
                if t in ("request", "response", "java", "javax", "org"):
                    out.append(t)
                else:
                    var_map.setdefault(t, f"VAR{len(var_map) + 1}")
                    out.append(var_map[t])
        else:
            out.append(t)
    return out


def mask_strings(std_toks):
    return ["STR" if (t.startswith('"') or t.startswith("'")) else t for t in std_toks]


def dedup_and_remove_conflicts(df: pd.DataFrame, key_col: str = "std_key", label_col: str = "label"):
    """Remove all conflicting-label token groups and keep first occurrence of duplicate keys."""
    n_raw = len(df)
    grp_nuniq = df.groupby(key_col)[label_col].nunique()
    conflict_keys = set(grp_nuniq[grp_nuniq > 1].index)
    n_conflict_groups = len(conflict_keys)
    n_conflict_rows = int(df[key_col].isin(conflict_keys).sum())
    df_nc = df[~df[key_col].isin(conflict_keys)].copy()
    dup_counts = df_nc[key_col].value_counts()
    n_dup_groups = int((dup_counts > 1).sum())
    df_clean = df_nc.drop_duplicates(subset=[key_col], keep="first").reset_index(drop=True)
    n_dup_removed = len(df_nc) - len(df_clean)
    info = {
        "n_raw": n_raw,
        "n_conflict_groups": n_conflict_groups,
        "n_conflict_rows_removed": n_conflict_rows,
        "n_dup_groups": n_dup_groups,
        "n_dup_rows_removed": n_dup_removed,
        "n_clean": len(df_clean),
        "pos_clean": int(df_clean[label_col].sum()),
        "neg_clean": int((1 - df_clean[label_col]).sum()),
    }
    return df_clean, info


def assign_group_splits(df: pd.DataFrame, group_col: str, label_col: str, seed: int,
                        val_frac: float = 0.15, test_frac: float = 0.15):
    """Greedy balanced group-disjoint split targeting ~70/15/15 for BOTH total and positive counts."""
    rng = np.random.RandomState(seed)
    gstats = df.groupby(group_col)[label_col].agg(["count", "sum"]).reset_index()
    gstats.columns = [group_col, "cnt", "pos"]
    total_cnt = gstats["cnt"].sum()
    total_pos = gstats["pos"].sum()
    targets = {
        "train": (total_cnt * (1 - val_frac - test_frac), total_pos * (1 - val_frac - test_frac)),
        "val": (total_cnt * val_frac, total_pos * val_frac),
        "test": (total_cnt * test_frac, total_pos * test_frac),
    }
    # Sort large groups first (with slight random tie-breaking across seeds for medium/small groups)
    gstats["rand"] = rng.rand(len(gstats))
    # Any single group > 15% of total MUST go to train to keep val/test realistic
    large = gstats[gstats["cnt"] > total_cnt * 0.12].sort_values("cnt", ascending=False)
    rest = gstats[gstats["cnt"] <= total_cnt * 0.12].copy()
    # Shuffle rest in size buckets so seeds produce genuinely different val/test repo sets
    rest["bucket"] = pd.qcut(rest["cnt"].rank(method="first"), q=min(5, len(rest)), labels=False)
    rest = rest.sort_values(["bucket", "rand"], ascending=[False, True])

    cur = {k: [0.0, 0.0] for k in ("train", "val", "test")}
    assign = {}
    for _, row in large.iterrows():
        assign[row[group_col]] = "train"
        cur["train"][0] += row["cnt"]
        cur["train"][1] += row["pos"]

    for _, row in rest.iterrows():
        c, p = row["cnt"], row["pos"]
        best_sp, best_score = None, 1e18
        for sp in ("val", "test", "train"):
            tc, tp = targets[sp]
            nc, np_ = cur[sp][0] + c, cur[sp][1] + p
            # Prefer filling splits furthest below their target ratio (both count and positives)
            # Penalize overshooting val/test strongly
            over_c = max(0.0, nc - tc * 1.08) / max(tc, 1.0)
            over_p = max(0.0, np_ - tp * 1.15) / max(tp, 1.0)
            fill_c = cur[sp][0] / max(tc, 1.0)
            fill_p = cur[sp][1] / max(tp, 1.0)
            score = (fill_c + fill_p) + 5.0 * (over_c + over_p)
            if score < best_score:
                best_score = score
                best_sp = sp
        assign[row[group_col]] = best_sp
        cur[best_sp][0] += c
        cur[best_sp][1] += p

    return df[group_col].map(assign).values


def verify_zero_leakage(df: pd.DataFrame, split_col: str, key_col: str = "std_key",
                        group_col: str | None = None):
    tr = df[df[split_col] == "train"]
    va = df[df[split_col] == "val"]
    te = df[df[split_col] == "test"]
    s_tr, s_va, s_te = set(tr[key_col]), set(va[key_col]), set(te[key_col])
    assert len(s_tr & s_va) == 0, f"Token leakage tr&va in {split_col}"
    assert len(s_tr & s_te) == 0, f"Token leakage tr&te in {split_col}"
    assert len(s_va & s_te) == 0, f"Token leakage va&te in {split_col}"
    res = {
        "n_train": len(tr), "pos_train": int(tr["label"].sum()),
        "n_val": len(va), "pos_val": int(va["label"].sum()),
        "n_test": len(te), "pos_test": int(te["label"].sum()),
        "token_overlap_tr_va": 0, "token_overlap_tr_te": 0, "token_overlap_va_te": 0,
    }
    if group_col:
        g_tr, g_va, g_te = set(tr[group_col]), set(va[group_col]), set(te[group_col])
        assert len(g_tr & g_va) == 0, f"Group leakage tr&va in {split_col}"
        assert len(g_tr & g_te) == 0, f"Group leakage tr&te in {split_col}"
        assert len(g_va & g_te) == 0, f"Group leakage va&te in {split_col}"
        res.update({
            f"groups_train": len(g_tr), f"groups_val": len(g_va), f"groups_test": len(g_te),
            f"group_overlap": 0,
        })
    return res


# =====================================================================
# 1. OWASP Benchmark Java 1.2
# =====================================================================
def prepare_owasp():
    print("[1/3] Preparing OWASP Benchmark Java 1.2 ...")
    src_dir = ROOT / "BenchmarkJava/src/main/java/org/owasp/benchmark/testcode"
    labels_csv = ROOT / "BenchmarkJava/expectedresults-1.2.csv"
    feat_csv = ROOT / "results/feature_table_v3_fsb.csv"
    feat = {r["TestName"]: r for r in csv.DictReader(open(feat_csv, encoding="utf-8-sig"))}

    rows = []
    for row in csv.reader(open(labels_csv, encoding="utf-8")):
        if not row or row[0].startswith("#"):
            continue
        name, cat, vuln, cwe = row[0].strip(), row[1].strip(), row[2].strip().lower() == "true", f"CWE-{row[3].strip()}"
        code = (src_dir / f"{name}.java").read_text(encoding="utf-8")
        i = code.find("public void doPost")
        body = code[i:] if i >= 0 else code
        toks = tokenize_java(body, anonymize_juliet=False)
        raw_t = [t for _, t in toks]
        std_t = standardize_tokens(toks)
        msk_t = mask_strings(std_t)
        f = feat[name]
        rows.append({
            "sample_id": name,
            "category": cat,
            "cwe": cwe,
            "label": int(vuln),
            "code": body,
            "raw_tokens": " ".join(raw_t),
            "std_tokens": " ".join(std_t),
            "masked_tokens": " ".join(msk_t),
            "std_key": hashlib.sha256(" ".join(std_t).encode("utf-8")).hexdigest(),
            "tok_len": len(std_t),
            "semgrep_flag": int(f["semgrep_flag"]),
            "semgrep_n_findings": int(float(f.get("semgrep_n_findings", f["semgrep_flag"]))),
            "fsb_flag": int(f["fsb_flag"]),
            "fsb_n_bugs": int(float(f.get("fsb_n_bugs", f["fsb_flag"]))),
        })
    df_raw = pd.DataFrame(rows)
    df_clean, dedup_info = dedup_and_remove_conflicts(df_raw)

    # 5 stratified 70/15/15 splits on (category + label)
    strat_key = df_clean["category"] + "_" + df_clean["label"].astype(str)
    split_checks = {}
    for s_idx, seed in enumerate(SEEDS):
        sss1 = StratifiedShuffleSplit(n_splits=1, test_size=0.30, random_state=seed)
        tr_idx, tmp_idx = next(sss1.split(df_clean, strat_key))
        sss2 = StratifiedShuffleSplit(n_splits=1, test_size=0.50, random_state=seed + 1)
        va_rel, te_rel = next(sss2.split(df_clean.iloc[tmp_idx], strat_key.iloc[tmp_idx]))
        sp = np.array(["train"] * len(df_clean), dtype=object)
        sp[tmp_idx[va_rel]] = "val"
        sp[tmp_idx[te_rel]] = "test"
        col = f"split_s{s_idx}"
        df_clean[col] = sp
        split_checks[col] = verify_zero_leakage(df_clean, col)

    out_path = PROC / "owasp_clean.parquet"
    df_clean.to_parquet(out_path, index=False)
    print(f"  OWASP saved: {out_path} ({len(df_clean)} rows, raw={dedup_info['n_raw']}, removed={dedup_info['n_dup_rows_removed']})")
    return {
        "dataset": "OWASP Benchmark Java 1.2",
        "dedup": dedup_info,
        "tok_len": {
            "min": int(df_clean["tok_len"].min()),
            "median": int(df_clean["tok_len"].median()),
            "p95": int(np.percentile(df_clean["tok_len"], 95)),
            "max": int(df_clean["tok_len"].max()),
        },
        "cwe_counts": df_clean.groupby(["category", "cwe", "label"]).size().unstack(fill_value=0).reset_index().to_dict("records"),
        "splits": split_checks,
    }


# =====================================================================
# 2. MegaVul-Java (MSR 2024)
# =====================================================================
def prepare_megavul():
    print("[2/3] Preparing MegaVul-Java (MSR 2024) ...")
    dfs = []
    for sp in ("train", "validation", "test"):
        d = pd.read_parquet(ROOT / f"data/megavul_java/{sp}-00000-of-00001.parquet")
        d["orig_split"] = sp
        dfs.append(d)
    df_orig = pd.concat(dfs, ignore_index=True)

    # Audit original public split BEFORE cleaning
    orig_norm = df_orig["input"].fillna("").str.strip().str.replace(r"\s+", " ", regex=True)
    df_orig["orig_norm"] = orig_norm
    o_tr = set(df_orig[df_orig.orig_split == "train"]["orig_norm"])
    o_va = set(df_orig[df_orig.orig_split == "validation"]["orig_norm"])
    o_te = set(df_orig[df_orig.orig_split == "test"]["orig_norm"])
    r_tr = set(df_orig[df_orig.orig_split == "train"]["repo_name"])
    r_te = set(df_orig[df_orig.orig_split == "test"]["repo_name"])
    orig_audit = {
        "n_raw": len(df_orig),
        "pos_raw": int(df_orig["is_vulnerable"].sum()),
        "neg_raw": int((1 - df_orig["is_vulnerable"]).sum()),
        "exact_dups_raw": int(len(df_orig) - orig_norm.nunique()),
        "exact_label_conflicts_raw": int((df_orig.groupby("orig_norm")["is_vulnerable"].nunique() > 1).sum()),
        "orig_leak_tr_va": len(o_tr & o_va),
        "orig_leak_tr_te": len(o_tr & o_te),
        "orig_leak_va_te": len(o_va & o_te),
        "orig_repo_overlap_tr_te": len(r_tr & r_te),
        "orig_test_repos": len(r_te),
    }
    print("  MegaVul original split audit:", orig_audit)

    # Tokenize & standardize all 41,949 functions
    raw_list, std_list, msk_list, key_list, len_list, cwe_first = [], [], [], [], [], []
    for code, cwes in zip(df_orig["input"].fillna(""), df_orig["cwe_ids"]):
        toks = tokenize_java(code, anonymize_juliet=False)
        raw_t = [t for _, t in toks]
        std_t = standardize_tokens(toks)
        msk_t = mask_strings(std_t)
        raw_list.append(" ".join(raw_t))
        std_s = " ".join(std_t)
        std_list.append(std_s)
        msk_list.append(" ".join(msk_t))
        key_list.append(hashlib.sha256(std_s.encode("utf-8")).hexdigest())
        len_list.append(len(std_t))
        c0 = str(cwes[0]) if (cwes is not None and len(cwes) > 0) else "NONE"
        cwe_first.append(c0)

    df_work = pd.DataFrame({
        "sample_id": [f"MVJ_{i:05d}" for i in range(len(df_orig))],
        "repo_name": df_orig["repo_name"].fillna("unknown").astype(str),
        "cve_id": df_orig["cve_id"].fillna("").astype(str),
        "cwe": cwe_first,
        "commit_hash": df_orig["commit_hash"].fillna("").astype(str),
        "func_name": df_orig["func_name"].fillna("").astype(str),
        "label": df_orig["is_vulnerable"].astype(int),
        "code": df_orig["input"].fillna(""),
        "raw_tokens": raw_list,
        "std_tokens": std_list,
        "masked_tokens": msk_list,
        "std_key": key_list,
        "tok_len": len_list,
    })
    # Filter degenerate ultra-short stubs (< 5 tokens)
    n_short = int((df_work["tok_len"] < 5).sum())
    df_work = df_work[df_work["tok_len"] >= 5].reset_index(drop=True)
    df_clean, dedup_info = dedup_and_remove_conflicts(df_work)
    dedup_info["n_short_lt5_removed"] = n_short

    # 5 strict REPO-DISJOINT splits (~70/15/15)
    split_checks = {}
    for s_idx, seed in enumerate(SEEDS):
        col = f"split_s{s_idx}"
        df_clean[col] = assign_group_splits(df_clean, "repo_name", "label", seed)
        split_checks[col] = verify_zero_leakage(df_clean, col, group_col="repo_name")

    out_path = PROC / "megavul_java_clean.parquet"
    df_clean.to_parquet(out_path, index=False)
    print(f"  MegaVul-Java saved: {out_path} ({len(df_clean)} rows, pos={dedup_info['pos_clean']}, neg={dedup_info['neg_clean']})")
    print("  Split s0 check:", split_checks["split_s0"])
    return {
        "dataset": "MegaVul-Java (MSR 2024)",
        "original_split_audit": orig_audit,
        "dedup": dedup_info,
        "n_repos_clean": int(df_clean["repo_name"].nunique()),
        "n_cves_clean": int(df_clean[df_clean["cve_id"] != ""]["cve_id"].nunique()),
        "tok_len": {
            "min": int(df_clean["tok_len"].min()),
            "median": int(df_clean["tok_len"].median()),
            "p95": int(np.percentile(df_clean["tok_len"], 95)),
            "max": int(df_clean["tok_len"].max()),
        },
        "top_cwes_vuln": dict(Counter(df_clean[df_clean["label"] == 1]["cwe"]).most_common(12)),
        "top_repos": dict(df_clean["repo_name"].value_counts().head(10).to_dict()),
        "splits": split_checks,
    }


# =====================================================================
# 3. NIST SARD Juliet Test Suite for Java v1.3 (10 OWASP-matched CWEs)
# =====================================================================
JULIET_CWE_MAP = {
    "CWE23_Relative_Path_Traversal": ("pathtraver", "CWE-23"),
    "CWE36_Absolute_Path_Traversal": ("pathtraver", "CWE-36"),
    "CWE78_OS_Command_Injection": ("cmdi", "CWE-78"),
    "CWE80_XSS": ("xss", "CWE-80"),
    "CWE89_SQL_Injection": ("sqli", "CWE-89"),
    "CWE90_LDAP_Injection": ("ldapi", "CWE-90"),
    "CWE327_Use_Broken_Crypto": ("crypto", "CWE-327"),
    "CWE328_Reversible_One_Way_Hash": ("hash", "CWE-328"),
    "CWE338_Weak_PRNG": ("weakrand", "CWE-338"),
    "CWE614_Sensitive_Cookie_Without_Secure": ("securecookie", "CWE-614"),
    "CWE643_Xpath_Injection": ("xpathi", "CWE-643"),
}

METHOD_HDR_RE = re.compile(
    r"(?:public|private|protected)\s+(?:static\s+)?void\s+(bad|good1|good2|goodG2B\d*|goodB2G\d*)\s*\([^)]*\)\s*(?:throws\s+[^{]+)?\{",
    re.S,
)


def extract_juliet_methods(src: str):
    """Extract self-contained bad() and good1/goodG2B*/goodB2G*() methods via brace matching."""
    # Strip comments BEFORE brace counting so braces in comments don't break parsing
    no_cmt = re.sub(r"/\*.*?\*/", " ", src, flags=re.S)
    no_cmt = re.sub(r"//[^\n]*", " ", no_cmt)
    methods = []
    for m in METHOD_HDR_RE.finditer(no_cmt):
        mname = m.group(1)
        start = m.start()
        brace_idx = no_cmt.find("{", m.end() - 1)
        depth, i, n = 0, brace_idx, len(no_cmt)
        in_str, in_chr, esc = False, False, False
        while i < n:
            ch = no_cmt[i]
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif in_str:
                if ch == '"':
                    in_str = False
            elif in_chr:
                if ch == "'":
                    in_chr = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "'":
                    in_chr = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        methods.append((mname, no_cmt[start:i + 1]))
                        break
            i += 1
    return methods


def prepare_juliet():
    print("[3/3] Preparing NIST SARD Juliet Java v1.3 (10 OWASP-matched CWE groups) ...")
    zpath = ROOT / "downloads/juliet-java-1.3.zip"
    rows = []
    # Single-file self-contained variants: _01.java .. _17.java (avoid split multi-file _51a/_51b)
    single_file_re = re.compile(r"^(CWE\d+_.+)_(\d{2})\.java$")

    with zipfile.ZipFile(zpath) as z:
        for entry in z.namelist():
            if not entry.endswith(".java") or "/testcases/" not in entry:
                continue
            rel = entry.split("/testcases/", 1)[1]
            cwe_dir = rel.split("/")[0]
            if cwe_dir not in JULIET_CWE_MAP:
                continue
            fname = Path(entry).name
            m = single_file_re.match(fname)
            if not m:
                continue
            variant_num = int(m.group(2))
            if variant_num > 17:
                continue
            base_template = m.group(1)
            owasp_cat, cwe_id = JULIET_CWE_MAP[cwe_dir]
            txt = z.read(entry).decode("utf-8", errors="ignore")
            for mname, mcode in extract_juliet_methods(txt):
                label = 1 if mname == "bad" else 0
                toks = tokenize_java(mcode, anonymize_juliet=True)
                if len(toks) < 10:
                    continue
                raw_t = [t for _, t in toks]
                std_t = standardize_tokens(toks)
                msk_t = mask_strings(std_t)
                std_s = " ".join(std_t)
                rows.append({
                    "sample_id": f"{fname[:-5]}::{mname}",
                    "base_template": base_template,
                    "category": owasp_cat,
                    "cwe": cwe_id,
                    "cwe_dir": cwe_dir,
                    "variant": variant_num,
                    "label": label,
                    "code": mcode,
                    "raw_tokens": " ".join(raw_t),
                    "std_tokens": std_s,
                    "masked_tokens": " ".join(msk_t),
                    "std_key": hashlib.sha256(std_s.encode("utf-8")).hexdigest(),
                    "tok_len": len(std_t),
                })

    df_raw = pd.DataFrame(rows)
    df_clean, dedup_info = dedup_and_remove_conflicts(df_raw)

    # 5 strict TEMPLATE-DISJOINT splits (~70/15/15) so bad() & good() from same template never split!
    split_checks = {}
    for s_idx, seed in enumerate(SEEDS):
        col = f"split_s{s_idx}"
        df_clean[col] = assign_group_splits(df_clean, "base_template", "label", seed)
        split_checks[col] = verify_zero_leakage(df_clean, col, group_col="base_template")

    out_path = PROC / "juliet_java_clean.parquet"
    df_clean.to_parquet(out_path, index=False)
    print(f"  Juliet-Java saved: {out_path} ({len(df_clean)} rows, raw={dedup_info['n_raw']}, pos={dedup_info['pos_clean']}, neg={dedup_info['neg_clean']})")
    print("  Split s0 check:", split_checks["split_s0"])
    return {
        "dataset": "NIST SARD Juliet Java v1.3 (10 OWASP-matched CWEs, variants 01-17)",
        "dedup": dedup_info,
        "n_templates": int(df_clean["base_template"].nunique()),
        "tok_len": {
            "min": int(df_clean["tok_len"].min()),
            "median": int(df_clean["tok_len"].median()),
            "p95": int(np.percentile(df_clean["tok_len"], 95)),
            "max": int(df_clean["tok_len"].max()),
        },
        "cwe_counts": df_clean.groupby(["category", "cwe", "label"]).size().unstack(fill_value=0).reset_index().to_dict("records"),
        "splits": split_checks,
    }


def main():
    report = {
        "owasp": prepare_owasp(),
        "megavul_java": prepare_megavul(),
        "juliet_java": prepare_juliet(),
    }
    rpath = OUT / "data_audit_report.json"
    rpath.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print("\nALL 3 DATASETS PREPARED & ZERO-LEAKAGE VERIFIED ->", rpath)


if __name__ == "__main__":
    main()
