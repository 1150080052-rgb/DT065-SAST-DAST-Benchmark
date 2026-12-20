import json, re, collections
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

REL = {'22', '327', '328', '330', '501', '614', '643', '78', '79', '89', '90'}
LV = {'LOW': 1, 'MEDIUM': 2, 'HIGH': 3}
pat = re.compile(r'BenchmarkTest\d{5}')

ft = pd.read_csv('results/feature_table_v1.csv', encoding='utf-8-sig')
d = json.loads(open('results/semgrep_repeat_1.json', 'rb').read().decode('utf-8-sig'))

short = {}
for r in d['results']:
    short[r['check_id']] = r['check_id'].split('.')[-1]
assert len(set(short.values())) == len(short), 'ten rut gon check_id bi trung'
rule_cols = ['r_' + short[k].replace('-', '_') for k in sorted(short)]

per = collections.defaultdict(lambda: collections.defaultdict(float))
rules_seen = collections.defaultdict(set)
for r in d['results']:
    m = pat.search(r.get('path', ''))
    if not m:
        continue
    t = m.group(0)
    e = r['extra']; md = e.get('metadata') or {}
    per[t]['n_findings'] += 1
    per[t]['r_' + short[r['check_id']].replace('-', '_')] += 1
    rules_seen[t].add(r['check_id'])
    sev = (e.get('severity') or '').upper()
    if sev == 'ERROR':
        per[t]['sev_error'] += 1
    elif sev == 'WARNING':
        per[t]['sev_warning'] += 1
    for key, col in (('confidence', 'max_conf'), ('impact', 'max_impact'), ('likelihood', 'max_likelihood')):
        per[t][col] = max(per[t][col], LV.get(str(md.get(key, '')).upper(), 0))
    cw = set(re.findall(r'CWE-(\d+)', json.dumps(md.get('cwe'))))
    if cw & REL:
        per[t]['rel_n'] += 1

base_cols = ['n_findings', 'n_rules', 'sev_error', 'sev_warning', 'max_conf', 'max_impact', 'max_likelihood', 'rel_n'] + rule_cols
rows_ft = []
for t in ft['TestName']:
    row = {'TestName': t}
    for c in base_cols:
        row[c] = per[t].get(c, 0.0) if t in per else 0.0
    row['n_rules'] = len(rules_seen[t]) if t in rules_seen else 0
    rows_ft.append(row)
rf_df = pd.DataFrame(rows_ft)
df = ft.merge(rf_df, on='TestName', how='left')
df['rel_flag'] = (df['rel_n'] > 0).astype(int)
print('KIEM TRA: testcase co finding =', int((df['n_findings'] > 0).sum()), '(ky vong 1833); khop semgrep_flag:',
      bool(((df['n_findings'] > 0).astype(int) == df['semgrep_flag']).all()))
print('So rule:', len(rule_cols), '| testcase co finding thuoc 11 lop CWE (rel_flag=1):', int(df['rel_flag'].sum()))
df.to_csv('results/feature_table_v2.csv', index=False, encoding='utf-8-sig')

F_RULE = ['n_findings', 'n_rules', 'sev_error', 'sev_warning', 'max_conf', 'max_impact', 'max_likelihood', 'rel_n', 'rel_flag'] + rule_cols
F_HYB = F_RULE + ['zap_high', 'zap_medium', 'zap_low', 'zap_info', 'zap_relevant']
y = df['y'].values
flag = df['semgrep_flag'].values
relflag = df['rel_flag'].values

ths = np.round(np.arange(0.05, 0.96, 0.01), 2)
rskf = RepeatedStratifiedKFold(n_splits=5, n_repeats=5, random_state=42)
rows = []
for k, (tr, te) in enumerate(rskf.split(np.zeros(len(y)), y)):
    yt, ye = y[tr], y[te]
    rows.append(dict(fold=k, model='M0 Semgrep any finding', **met(ye, flag[te])))
    rows.append(dict(fold=k, model='M1 luat: co finding thuoc 11 lop CWE', **met(ye, relflag[te])))
    r0 = met(yt, flag[tr])['Recall']
    for name, cols in (('M2 RF muc luat Semgrep', F_RULE), ('M3 RF muc luat + ZAP', F_HYB)):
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
        rows.append(dict(fold=k, model=name + ' | nguong Recall~baseline', **met(ye, (pte >= t2).astype(int))))

res = pd.DataFrame(rows)
res.to_csv('results/rule_features_cv_v1_folds.csv', index=False, encoding='utf-8-sig')
base = res[res['model'] == 'M0 Semgrep any finding'].set_index('fold')
out = []
for mname, g in res.groupby('model', sort=False):
    g = g.set_index('fold')
    dF = g['F1'] - base['F1']
    dFP = g['FP'] - base['FP']
    out.append(dict(model=mname,
                    Precision=f"{g['Precision'].mean():.4f}+-{g['Precision'].std():.4f}",
                    Recall=f"{g['Recall'].mean():.4f}+-{g['Recall'].std():.4f}",
                    F1=f"{g['F1'].mean():.4f}+-{g['F1'].std():.4f}",
                    Specificity=f"{g['Specificity'].mean():.4f}+-{g['Specificity'].std():.4f}",
                    dF1_vs_M0=f"{dF.mean():+.4f}+-{dF.std():.4f}",
                    folds_F1_tot_hon=f"{int((dF > 0).sum())}/25",
                    dFP_vs_M0=f"{dFP.mean():+.1f}",
                    dFN_vs_M0=f"{(g['FN'] - base['FN']).mean():+.1f}"))
summ = pd.DataFrame(out)
print(summ.to_string(index=False))
summ.to_csv('results/rule_features_cv_v1_summary.csv', index=False, encoding='utf-8-sig')

# do quan trong dac trung (mo hinh M2 huan luyen tren toan bo du lieu, chi de mo ta)
rf = RandomForestClassifier(n_estimators=200, min_samples_leaf=3, random_state=42, n_jobs=-1).fit(df[F_RULE].values, y)
imp = sorted(zip(F_RULE, rf.feature_importances_), key=lambda kv: -kv[1])[:8]
print('Top dac trung M2 (toan bo du lieu, chi mo ta):', [(k, round(float(v), 3)) for k, v in imp])
