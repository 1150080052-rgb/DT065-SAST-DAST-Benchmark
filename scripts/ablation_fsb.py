import numpy as np, pandas as pd
from scipy import stats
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

df = pd.read_csv('results/feature_table_v3_fsb.csv', encoding='utf-8-sig')
type_cols = [c for c in df.columns if c.startswith('ft_')]
F_SG = ['n_findings', 'n_rules', 'sev_error', 'sev_warning', 'max_conf', 'max_impact', 'max_likelihood', 'rel_n', 'rel_flag'] + [c for c in df.columns if c.startswith('r_')]
F_FSB = ['fsb_n', 'fsb_n_p1', 'fsb_n_p2', 'fsb_n_p3', 'fsb_min_prio', 'fsb_min_rank'] + type_cols
F_ALL = F_SG + F_FSB + ['agree_sg_fsb']
VARIANTS = {
    'A2 M4 bo agree_sg_fsb': [c for c in F_ALL if c != 'agree_sg_fsb'],
    'A3 M4 bo cot loai bug FSB': [c for c in F_ALL if c not in type_cols],
    'A4 chi 4 co nhi phan (semgrep, fsb, fsb p<=2, dong thuan)': ['semgrep_flag', 'fsb_flag', 'fsb_p12_flag', 'agree_sg_fsb'],
}
y = df['y'].values
sg = df['semgrep_flag'].values
ths = np.round(np.arange(0.05, 0.96, 0.01), 2)
rskf = RepeatedStratifiedKFold(n_splits=5, n_repeats=5, random_state=42)
rows = []
for k, (tr, te) in enumerate(rskf.split(np.zeros(len(y)), y)):
    yt, ye = y[tr], y[te]
    r0 = met(yt, sg[tr])['Recall']
    for name, cols in VARIANTS.items():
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
new = pd.DataFrame(rows)
new.to_csv('results/fsb_ablation_folds.csv', index=False, encoding='utf-8-sig')
old = pd.read_csv('results/fsb_cv_folds.csv', encoding='utf-8-sig')
allr = pd.concat([old, new], ignore_index=True)

def get(model):
    return allr[allr['model'] == model].set_index('fold').sort_index()

M0 = get('M0 Semgrep any finding')
M4 = {'max-F1': get('M4 RF Semgrep + FSB + dong thuan | nguong max-F1'),
      'Recall~M0': get('M4 RF Semgrep + FSB + dong thuan | nguong Recall~M0')}

def nb(d, ratio=0.25):
    d = np.asarray(d, float); J = len(d); m = d.mean(); s2 = d.var(ddof=1)
    se = np.sqrt((1.0 / J + ratio) * s2)
    if se == 0:
        return m, float('nan'), float('nan'), (m, m)
    t = m / se; p = 2 * stats.t.sf(abs(t), J - 1)
    h = stats.t.ppf(0.975, J - 1) * se
    return m, t, p, (m - h, m + h)

print('=== BANG ABLATION (trung binh 25 fold) ===')
out = []
for model in ['M0 Semgrep any finding'] + [m for m in allr['model'].unique() if m.startswith(('M4', 'A'))]:
    g = get(model); dF = g['F1'] - M0['F1']
    out.append(dict(model=model, Precision=round(g['Precision'].mean(), 4), Recall=round(g['Recall'].mean(), 4),
                    F1=f"{g['F1'].mean():.4f}+-{g['F1'].std():.4f}", dF1_vs_M0=round(dF.mean(), 4),
                    folds_tot_hon=f"{int((dF > 0).sum())}/25", dFP=round((g['FP'] - M0['FP']).mean(), 1), dFN=round((g['FN'] - M0['FN']).mean(), 1)))
summ = pd.DataFrame(out)
print(summ.to_string(index=False))
summ.to_csv('results/fsb_ablation_summary.csv', index=False, encoding='utf-8-sig')

print('\n=== KIEM DINH t HIEU CHINH Nadeau-Bengio (J=25, df=24, ti le n_test/n_train=0.25) ===')
tests = []
for op, ref in M4.items():
    m, t, p, ci = nb(ref['F1'] - M0['F1'])
    tests.append(dict(so_sanh=f'M4 vs M0 [{op}]', dF1=round(m, 4), t=round(t, 3), p=round(p, 4), CI95=f'[{ci[0]:+.4f}, {ci[1]:+.4f}]'))
    for name in VARIANTS:
        g = get(name + ' | nguong ' + op)
        m, t, p, ci = nb(g['F1'] - M0['F1'])
        tests.append(dict(so_sanh=f'{name[:2]} vs M0 [{op}]', dF1=round(m, 4), t=round(t, 3), p=round(p, 4), CI95=f'[{ci[0]:+.4f}, {ci[1]:+.4f}]'))
        m, t, p, ci = nb(g['F1'] - ref['F1'])
        tests.append(dict(so_sanh=f'{name[:2]} vs M4 [{op}]', dF1=round(m, 4), t=round(t, 3), p=round(p, 4), CI95=f'[{ci[0]:+.4f}, {ci[1]:+.4f}]'))
tt = pd.DataFrame(tests)
print(tt.to_string(index=False))
tt.to_csv('results/fsb_corrected_ttest.csv', index=False, encoding='utf-8-sig')
print('\nGhi chu: so sanh chinh = 2 dong dau (M4 vs M0); cac dong con lai mang tinh tham do, chua hieu chinh da so sanh.')
