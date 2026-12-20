import json, re, collections
import numpy as np, pandas as pd
from sklearn.model_selection import train_test_split, GridSearchCV, StratifiedKFold, cross_val_predict
from sklearn.ensemble import RandomForestClassifier
from sklearn.calibration import CalibratedClassifierCV

def met(y, yp):
    y = np.asarray(y); yp = np.asarray(yp)
    tp = int(((y == 1) & (yp == 1)).sum()); fp = int(((y == 0) & (yp == 1)).sum())
    fn = int(((y == 1) & (yp == 0)).sum()); tn = int(((y == 0) & (yp == 0)).sum())
    P = tp / (tp + fp) if tp + fp else 0.0
    R = tp / (tp + fn) if tp + fn else 0.0
    F = 2 * P * R / (P + R) if P + R else 0.0
    S = tn / (tn + fp) if tn + fp else 0.0
    return dict(TP=tp, FP=fp, FN=fn, TN=tn, Precision=round(P, 4), Recall=round(R, 4),
                F1=round(F, 4), Specificity=round(S, 4), FPR=round(1 - S, 4))

REL = {'22', '327', '328', '330', '501', '614', '643', '78', '79', '89', '90'}
lab = {}
for line in open('data/expectedresults-1.2.csv', encoding='utf-8-sig'):
    if line.startswith('#') or not line.strip():
        continue
    p = [s.strip() for s in line.split(',')]
    lab[p[0]] = (p[1], p[2].lower() == 'true', p[3])
df = pd.DataFrame({'TestName': list(lab), 'y': [int(v[1]) for v in lab.values()]})

sg = pd.read_csv('results/semgrep_full_testcase_audit.csv', encoding='utf-8-sig')
sg['semgrep_flag'] = sg['HasFinding'].astype(str).str.lower().eq('true').astype(int)
sg['semgrep_cwe_match'] = sg['CweMatch'].astype(str).str.lower().eq('true').astype(int)
df = df.merge(sg[['TestName', 'semgrep_flag', 'semgrep_cwe_match']], on='TestName', how='left')
assert df['semgrep_flag'].notna().all(), 'thieu testcase trong file Semgrep'
df['semgrep_flag'] = df['semgrep_flag'].astype(int)
df['semgrep_cwe_match'] = df['semgrep_cwe_match'].astype(int)
print('KIEM TRA Semgrep toan bo dataset (ky vong TP1273 FP560 FN142 TN765):', met(df['y'], df['semgrep_flag']))

pat = re.compile(r'BenchmarkTest\d{5}')
a = json.load(open('results/zap_active_scan_alerts.json', encoding='utf-8-sig'))
z = collections.defaultdict(collections.Counter)
for x in a:
    m = pat.search((x.get('url') or '') + ' ' + (x.get('nodeName') or ''))
    if not m:
        continue
    t = m.group(0)
    z[t][(x.get('risk') or '').lower()] += 1
    if str(x.get('cweid')) in REL:
        z[t]['relevant'] += 1
def zc(k):
    return df['TestName'].map(lambda t: z[t][k] if t in z else 0)
df['zap_high'] = zc('high'); df['zap_medium'] = zc('medium'); df['zap_low'] = zc('low')
df['zap_info'] = zc('informational'); df['zap_relevant'] = (zc('relevant') > 0).astype(int)
df['zap_flag'] = ((df['zap_high'] + df['zap_medium'] + df['zap_low'] + df['zap_info']) > 0).astype(int)
df['num_tools'] = df['semgrep_flag'] + df['zap_flag']
df['agreement_semgrep_zap'] = ((df['semgrep_flag'] == 1) & (df['zap_relevant'] == 1)).astype(int)
df['weighted_severity'] = 3 * df['zap_high'] + 2 * df['zap_medium'] + df['zap_low']
print('zap_flag trung binh (1.0 = hang so):', round(df['zap_flag'].mean(), 3), '| zap_relevant so testcase:', int(df['zap_relevant'].sum()))
df.to_csv('results/feature_table_v1.csv', index=False, encoding='utf-8-sig')

F_PAPER = ['semgrep_flag', 'zap_high', 'zap_medium', 'zap_low', 'zap_info', 'zap_relevant',
           'num_tools', 'agreement_semgrep_zap', 'weighted_severity']
F_IMPR = F_PAPER + ['semgrep_cwe_match']

itr, ite = train_test_split(np.arange(len(df)), test_size=0.2, stratify=df['y'], random_state=42)
ytr, yte = df['y'].values[itr], df['y'].values[ite]
print('Train:', len(itr), 'Test:', len(ite), '| vulnerable trong test:', int(yte.sum()))
rows = [dict(model='Semgrep baseline (any finding), tap test', threshold='-', **met(yte, df['semgrep_flag'].values[ite]))]

def run(cols, name):
    X = df[cols].values
    gs = GridSearchCV(RandomForestClassifier(random_state=42, n_jobs=-1),
                      {'n_estimators': [100, 300], 'max_depth': [None, 5, 10], 'min_samples_leaf': [1, 5]},
                      scoring='f1', cv=StratifiedKFold(5, shuffle=True, random_state=42))
    gs.fit(X[itr], ytr)
    best = gs.best_estimator_
    print(name, 'best params:', gs.best_params_)
    print(name, 'feature importance:', dict(zip(cols, np.round(best.feature_importances_, 3))))
    cal = CalibratedClassifierCV(best, method='sigmoid', cv=5).fit(X[itr], ytr)
    pte = cal.predict_proba(X[ite])[:, 1]
    pcv = cross_val_predict(CalibratedClassifierCV(best, method='sigmoid', cv=5), X[itr], ytr,
                            cv=StratifiedKFold(5, shuffle=True, random_state=7), method='predict_proba')[:, 1]
    ths = np.round(np.arange(0.05, 0.96, 0.01), 2)
    f1s = [met(ytr, (pcv >= t).astype(int))['F1'] for t in ths]
    t_f1 = float(ths[int(np.argmax(f1s))])
    ok = [t for t in ths if met(ytr, (pcv >= t).astype(int))['Recall'] >= 0.90]
    opts = [(0.30, 'nguong 0.30 (theo bai)'), (t_f1, 'nguong max F1 tren train-CV')]
    if ok:
        opts.append((float(max(ok)), 'nguong Recall>=0.90 tren train-CV'))
    for t, tn in opts:
        rows.append(dict(model=name + ' | ' + tn, threshold=t, **met(yte, (pte >= t).astype(int))))

run(F_PAPER, 'RF dac trung theo bai')
run(F_IMPR, 'RF + semgrep_cwe_match')
res = pd.DataFrame(rows)
print(res.to_string(index=False))
res.to_csv('results/rf_reproduction_v1.csv', index=False, encoding='utf-8-sig')
