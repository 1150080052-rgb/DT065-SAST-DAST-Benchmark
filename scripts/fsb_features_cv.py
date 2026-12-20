import re, collections
import xml.etree.ElementTree as ET
import numpy as np, pandas as pd
from sklearn.model_selection import RepeatedStratifiedKFold, StratifiedKFold, cross_val_predict
from sklearn.ensemble import RandomForestClassifier

def met(y, yp):
    y = np.asarray(y); yp = np.asarray(yp)
    tp = int(((y == 1) & (yp == 1)).sum()); fp = int(((y == 0) & (yp == 1)).sum())
    fn = int(((y == 1) & (yp == 0)).sum()); tn = int(((y == 0) & (yp == 0)).sum())
    P = tp / (tp + fp) if tp + fp else 0.0
    R = tp / (tp + fn) if tp + fn else 0.0
    F = 2 * P * R / (P + R) if P + R else 0.0
    S = tn / (tn + fp) if tn + fp else 0.0
    return dict(Precision=P, Recall=R, F1=F, Specificity=S, FP=fp, FN=fn)

pat = re.compile(r'BenchmarkTest\d{5}')
df = pd.read_csv('results/feature_table_v2.csv', encoding='utf-8-sig')

per = collections.defaultdict(lambda: collections.defaultdict(float))
tot_types = collections.Counter()
for ev, el in ET.iterparse('BenchmarkJava/target/spotbugsXml.xml', events=('end',)):
    if el.tag.split('}')[-1] != 'BugInstance':
        continue
    cls = None
    for c in el.iter():
        if c.tag.split('}')[-1] == 'Class' and c.get('primary') == 'true':
            cls = c.get('classname'); break
    if cls is None:
        for c in el.iter():
            if c.tag.split('}')[-1] == 'Class':
                cls = c.get('classname'); break
    m = pat.search(cls or '')
    if m:
        t = m.group(0); typ = el.get('type'); pr = int(el.get('priority')); rk = int(el.get('rank'))
        per[t]['fsb_n'] += 1
        per[t]['fsb_n_p%d' % pr] += 1
        per[t]['fsb_min_prio'] = min(per[t].get('fsb_min_prio', 9), pr)
        per[t]['fsb_min_rank'] = min(per[t].get('fsb_min_rank', 99), rk)
        per[t]['ft_' + typ.lower()] += 1
        tot_types[typ] += 1
    el.clear()

keep = sorted(t for t, n in tot_types.items() if n >= 30)
type_cols = ['ft_' + t.lower() for t in keep]
rows = []
for t in df['TestName']:
    d = per.get(t, {})
    row = {'TestName': t, 'fsb_n': d.get('fsb_n', 0), 'fsb_n_p1': d.get('fsb_n_p1', 0),
           'fsb_n_p2': d.get('fsb_n_p2', 0), 'fsb_n_p3': d.get('fsb_n_p3', 0),
           'fsb_min_prio': d.get('fsb_min_prio', 4), 'fsb_min_rank': d.get('fsb_min_rank', 21)}
    for c in type_cols:
        row[c] = d.get(c, 0)
    rows.append(row)
fs = pd.DataFrame(rows)
df = df.merge(fs, on='TestName', how='left')
df['fsb_flag'] = (df['fsb_n'] > 0).astype(int)
df['fsb_p12_flag'] = ((df['fsb_n_p1'] + df['fsb_n_p2']) > 0).astype(int)
df['agree_sg_fsb'] = ((df['semgrep_flag'] == 1) & (df['fsb_p12_flag'] == 1)).astype(int)
print('KIEM TRA: testcase co finding FindSecBugs =', int(df['fsb_flag'].sum()), '(ky vong 2599) | so cot loai bug giu lai:', len(type_cols))
df.to_csv('results/feature_table_v3_fsb.csv', index=False, encoding='utf-8-sig')

F_SG = ['n_findings', 'n_rules', 'sev_error', 'sev_warning', 'max_conf', 'max_impact', 'max_likelihood', 'rel_n', 'rel_flag'] + [c for c in df.columns if c.startswith('r_')]
F_FSB = ['fsb_n', 'fsb_n_p1', 'fsb_n_p2', 'fsb_n_p3', 'fsb_min_prio', 'fsb_min_rank'] + type_cols
F_ALL = F_SG + F_FSB + ['agree_sg_fsb']

y = df['y'].values
sg = df['semgrep_flag'].values; fa = df['fsb_flag'].values; fp12 = df['fsb_p12_flag'].values
rules = {
    'M0 Semgrep any finding': sg,
    'B1 FindSecBugs any finding': fa,
    'B2 FindSecBugs priority<=2': fp12,
    'B3 Semgrep AND FSB(p<=2)': (sg & fp12),
    'B4 Semgrep OR FSB(p<=2)': (sg | fp12),
}
ths = np.round(np.arange(0.05, 0.96, 0.01), 2)
rskf = RepeatedStratifiedKFold(n_splits=5, n_repeats=5, random_state=42)
rows = []
for k, (tr, te) in enumerate(rskf.split(np.zeros(len(y)), y)):
    yt, ye = y[tr], y[te]
    for name, v in rules.items():
        rows.append(dict(fold=k, model=name, **met(ye, v[te])))
    r0 = met(yt, sg[tr])['Recall']
    for name, cols in (('M4 RF Semgrep + FSB + dong thuan', F_ALL), ('M5 RF chi FindSecBugs', F_FSB)):
        X = df[cols].values
        rf = RandomForestClassifier(n_estimators=200, min_samples_leaf=3, random_state=42, n_jobs=-1)
        pin = cross_val_predict(rf, X[tr], yt, cv=StratifiedKFold(5, shuffle=True, random_state=k), method='predict_proba')[:, 1]
        rf.fit(X[tr], yt)
        pte = rf.predict_proba(X[te])[:, 1]
        f1s = [met(yt, (pin >= t).astype(int))['F1'] for t in ths]
        t1 = float(ths[int(np.argmax(f1s))])
        ok = [t for t in ths if met(yt, (pin >= t).astype(int))['Recall'] >= r0 - 0.005]
        t2 = float(max(ok)) if ok else 0.05
        rows.append(dict(fold=k, model=name + ' | nguong max-F1', **met(ye, (pte >= t1).astype(int))))
        rows.append(dict(fold=k, model=name + ' | nguong Recall~M0', **met(ye, (pte >= t2).astype(int))))

res = pd.DataFrame(rows)
res.to_csv('results/fsb_cv_folds.csv', index=False, encoding='utf-8-sig')
base = res[res['model'] == 'M0 Semgrep any finding'].set_index('fold')
out = []
for mname, g in res.groupby('model', sort=False):
    g = g.set_index('fold')
    dF = g['F1'] - base['F1']
    out.append(dict(model=mname,
                    Precision=f"{g['Precision'].mean():.4f}", Recall=f"{g['Recall'].mean():.4f}",
                    F1=f"{g['F1'].mean():.4f}+-{g['F1'].std():.4f}",
                    Specificity=f"{g['Specificity'].mean():.4f}",
                    dF1_vs_M0=f"{dF.mean():+.4f}+-{dF.std():.4f}",
                    folds_tot_hon=f"{int((dF > 0).sum())}/25",
                    dFP=f"{(g['FP'] - base['FP']).mean():+.1f}", dFN=f"{(g['FN'] - base['FN']).mean():+.1f}"))
summ = pd.DataFrame(out)
print(summ.to_string(index=False))
summ.to_csv('results/fsb_cv_summary.csv', index=False, encoding='utf-8-sig')

rf = RandomForestClassifier(n_estimators=200, min_samples_leaf=3, random_state=42, n_jobs=-1).fit(df[F_ALL].values, y)
imp = sorted(zip(F_ALL, rf.feature_importances_), key=lambda kv: -kv[1])[:8]
print('Top dac trung M4 (toan bo du lieu, chi mo ta):', [(k, round(float(v), 3)) for k, v in imp])
