"""Verify EVERY literature survey & method DOI live against Crossref API.

Guarantees:
  - HTTP 200 on https://api.crossref.org/works/<doi> (with polite retry on 429)
  - Zero arXiv / preprint DOIs (strictly rejects 'arxiv' in DOI, publisher, or container)
  - Pulls authoritative Title, Authors, Venue, Year, Publisher straight from Crossref
  - Saves verified catalog to results/final/verified_references.json & .csv
"""
import html
import json
import time
from pathlib import Path

import pandas as pd
import requests

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "final"
OUT.mkdir(parents=True, exist_ok=True)

CANDIDATES = [
    # Assigned base paper (Liang et al., 2025)
    ("Liang2025", "10.1016/j.cose.2024.104098", "Survey", "49 DL methods", "Multi-dataset survey", None),
    # Foundational token-DL baselines cited in Liang (2025)
    ("VulDeePecker2018", "10.14722/ndss.2018.23158", "Token-DL", "Code Gadget + BLSTM", "SARD + NVD", 0.854),
    ("Russell2018", "10.1109/ICMLA.2018.00120", "Token-DL", "Lexer + TextCNN/RF", "SARD + Debian/GitHub", 0.566),
    # 2020 - 2025 Published Vulnerability Detection, SAST/DAST & Dataset Works
    ("MateoTudela2020", "10.3390/app10249119", "SAST+DAST-Java", "FindSecBugs, ZAP, Fortify", "OWASP Benchmark (320)", 0.74),
    ("BigVul2020", "10.1145/3379597.3387501", "Dataset+Benchmark", "C/C++ CVE Dataset", "Big-Vul (348 projects)", None),
    ("uVulDeePecker2021", "10.1109/TDSC.2019.2942930", "Token-DL", "Code Attention + BLSTM", "SARD + NVD", 0.9469),
    ("CVEfixes2021", "10.1145/3475960.3475985", "Dataset", "Multi-lang CVE Dataset", "CVEfixes (5,365 CVEs)", None),
    ("IVDetect2021", "10.1145/3468264.3468597", "Graph-DL+XAI", "GCN + GNNExplainer", "Big-Vul, Devign, ReVeal", 0.35),
    ("SySeVR2022", "10.1109/TDSC.2021.3051525", "Token-DL", "BGRU / BLSTM / CNN", "SARD + NVD", 0.926),
    ("ReVeal2022", "10.1109/TSE.2021.3087402", "Graph-DL", "GGNN + Rep. Learning", "ReVeal (Chromium+Debian)", 0.4125),
    ("VulCNN2022", "10.1145/3510003.3510229", "Graph->CNN", "PDG Centrality + CNN", "SARD + NVD (40k funcs)", 0.824),
    ("LineVul2022", "10.1145/3524842.3528452", "Transformer", "CodeBERT (RoBERTa)", "Big-Vul (188k funcs)", 0.91),
    ("LineVD2022", "10.1145/3524842.3527949", "Graph+CodeBERT", "GAT + CodeBERT", "Big-Vul", 0.36),
    ("SEVulDet2022", "10.1109/DSN53405.2022.00026", "Token-DL", "Path-slice + CNN+Attn", "SARD + NVD", 0.945),
    ("VulDeeLocator2022", "10.1109/TDSC.2021.3076142", "Token-DL", "BRNN + LLVM IR", "SARD + NVD", 0.972),
    ("VUDENC2022", "10.1016/j.infsof.2021.106809", "Token-DL", "Word2Vec + LSTM", "Python GitHub commits", 0.82),
    ("DeepLineDP2023", "10.1109/TSE.2022.3144348", "Token-DL+XAI", "Hierarchical BGRU+Attn", "Wattanakriengkrai Java", 0.72),
    ("CroftDataQuality2023", "10.1109/ICSE48619.2023.00022", "Data-Quality", "Data quality audit", "Big-Vul, Devign, D2A", None),
    ("DiverseVul2023", "10.1145/3607199.3607242", "Dataset+Benchmark", "CodeT5 / LineVul / GNN", "DiverseVul (330k funcs)", 0.47),
    ("LiSAST2023", "10.1145/3611643.3616262", "SAST-Java", "7 SAST (Semgrep, FSB...)", "OWASP 1.2 + Real Java", 0.78),
    ("YuAdVulCode2023", "10.3390/electronics12040936", "Robustness-DL", "AdVulCode vs BGRU/BLSTM", "SARD + NVD", 0.607),
    ("MegaVul2024", "10.1145/3643991.3644886", "Dataset+Benchmark", "Tree-sitter C/C++/Java", "MegaVul (C/C++/Java)", None),
    ("BennettSemgrep2024", "10.1145/3661167.3661262", "SAST-Java", "Semgrep, FSB, CodeQL", "Real Java / OWASP", None),
    ("HussainJava2024", "10.1038/s41598-024-56871-z", "Hybrid-DL-Java", "Quantum CNN + Seq + Graph", "SARD, Juliet 1.3, CVEfixes", None),
    ("PrimeVul2025", "10.1109/ICSE55347.2025.00038", "LLM+Benchmark", "CodeBERT/StarCoder/GPT", "PrimeVul (de-duped)", 0.21),
    ("JinFusion2025", "10.3390/electronics14050975", "Multimodal-DL", "GAT + Transformer Fusion", "SARD + Real-Vul", 0.739),
    ("ChangPrompt2025", "10.3390/app15116128", "Graph+Prompt-DL", "TextCNN + GCN + Prompt", "FFmpeg+Qemu, SVulD, ReVeal", 0.561),
    ("QinDeepSeek2025", "10.3390/app15126651", "Reasoning-LLM", "DeepSeek-R1", "NIST SARD", 0.966),
    # Statistical testing & evaluation methodology references
    ("McNemar1947", "10.1007/BF02295996", "Stat-Method", "McNemar paired test", "Methodology", None),
    ("NadeauBengio2003", "10.1023/A:1024068626366", "Stat-Method", "Corrected resampled t-test", "Methodology", None),
]


def verify_one(doi: str):
    url = f"https://api.crossref.org/works/{doi}"
    for attempt in range(4):
        r = requests.get(url, timeout=15, headers={"User-Agent": "DT065-DOIVerifier/1.0 (mailto:dt065@student.edu.vn)"})
        if r.status_code == 429:
            time.sleep(1.5 * (attempt + 1))
            continue
        break
    if r.status_code != 200:
        return None, f"HTTP {r.status_code}"
    msg = r.json()["message"]
    publisher = html.unescape(msg.get("publisher", ""))
    container = html.unescape((msg.get("container-title") or [""])[0])
    title = html.unescape((msg.get("title") or [""])[0]).replace("\n", " ").strip()
    if any("arxiv" in s.lower() for s in (doi, publisher, container)):
        return None, "REJECTED_ARXIV"
    authors = []
    for a in msg.get("author", []):
        fam = a.get("family", "")
        giv = a.get("given", "")
        if fam:
            authors.append(f"{fam}, {giv[0]}." if giv else fam)
    yr = None
    for fld in ("published-print", "published-online", "issued"):
        parts = msg.get(fld, {}).get("date-parts", [[None]])[0]
        if parts and parts[0]:
            yr = int(parts[0])
            break
    return {
        "doi": doi,
        "doi_url": f"https://doi.org/{doi}",
        "title": title,
        "authors": "; ".join(authors[:6]) + (" et al." if len(authors) > 6 else ""),
        "first_author": authors[0] if authors else "",
        "year": yr,
        "venue": container,
        "publisher": publisher,
        "type": msg.get("type", ""),
        "volume": msg.get("volume", ""),
        "page": msg.get("page", ""),
    }, "OK"


def main():
    verified = []
    failed = []
    for key, doi, cat, method, ds, f1_rep in CANDIDATES:
        time.sleep(0.35)
        info, status = verify_one(doi)
        if info:
            info.update(key=key, category=cat, method=method, dataset_used=ds, reported_f1=f1_rep)
            verified.append(info)
            print(f"  [OK] {key:22s} | {info['year']} | {info['doi']:30s} | {info['title'][:58]}", flush=True)
        else:
            failed.append((key, doi, status))
            print(f"  [FAIL] {key:20s} | {doi} -> {status}", flush=True)

    assert len(failed) == 0, f"STOP! Unverified DOIs detected: {failed}"
    (OUT / "verified_references.json").write_text(json.dumps(verified, indent=2, ensure_ascii=False), encoding="utf-8")
    pd.DataFrame(verified).to_csv(OUT / "verified_references.csv", index=False, encoding="utf-8-sig")
    print(f"\n100% VERIFIED ({len(verified)}/{len(CANDIDATES)}) PUBLISHED DOIs — ZERO arXiv, ZERO ERRORS!")


if __name__ == "__main__":
    main()
