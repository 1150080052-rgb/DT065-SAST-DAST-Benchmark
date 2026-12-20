import numpy as np, pandas as pd
from sklearn.model_selection import train_test_split, GridSearchCV, StratifiedKFold, cross_val_predict
from sklearn.ensemble import RandomForestClassifier
from sklearn.calibration import CalibratedClassifierCV

# Quy trinh GIONG HET rf_reproduce.py (80/20 stratified, random_state=42, GridSearch 5-fold,
# Platt scaling, nguong 0.30), chi them dac trung SpotBugs/FindSecBugs de kiem tra nguyen nhan chenh lech.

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

df = pd.read_csv('results/feature_table_v3_fsb.csv', encoding='utf-8-sig')
v1 = pd.read_csv('results/feature_table_v1.csv', encoding='utf-8-sig')
assert (df['TestName'].values == v1['TestName'].values).all() and (df['y'].values == v1['y'].values).all(), \
    'thu tu testcase khac v1: chia train/test se khac'

F_PAPER = ['semgrep_flag', 'zap_high', 'zap_medium', 'zap_low', 'zap_info', 'zap_relevant',
           'num_tools', 'agreement_semgrep_zap', 'weighted_severity']
F_FSB_SUM = ['fsb_flag', 'fsb_p12_flag', 'fsb_n', 'fsb_n_p1', 'fsb_n_p2', 'fsb_n_p3', 'fsb_min_prio', 'fsb_min_rank']
type_cols = [c for c in df.columns if c.startswith('ft_')]
F_SG = ['n_findings', 'n_rules', 'sev_error', 'sev_warning', 'max_conf', 'max_impact', 'max_likelihood',
        'rel_n', 'rel_flag'] + [c for c in df.columns if c.startswith('r_')]

SETS = [
    ('A. Dac trung theo bai (Semgrep+ZAP) - doi chung', F_PAPER),
    ('B. A + tom tat SpotBugs/FindSecBugs', F_PAPER + F_FSB_SUM + ['agree_sg_fsb']),
    ('C. B + loai bug FindSecBugs', F_PAPER + F_FSB_SUM + type_cols + ['agree_sg_fsb']),
    ('D. C + dac trung chi tiet Semgrep', F_PAPER + F_SG + F_FSB_SUM + type_cols + ['agree_sg_fsb']),
]

itr, ite = train_test_split(np.arange(len(df)), test_size=0.2, stratify=df['y'], random_state=42)
ytr, yte = df['y'].values[itr], df['y'].values[ite]
print('Train:', len(itr), 'Test:', len(ite), '| vulnerable trong test:', int(yte.sum()))
sg_te = df['semgrep_flag'].values[ite]; fsb_te = df['fsb_flag'].values[ite]
rows = [
    dict(model='Semgrep (any finding), tap test', threshold='-', **met(yte, sg_te)),
    dict(model='FindSecBugs (any finding), tap test', threshold='-', **met(yte, fsb_te)),
    dict(model='Semgrep OR FindSecBugs, tap test', threshold='-', **met(yte, (sg_te | fsb_te))),
]

def run(cols, name):
    X = df[cols].values
    gs = GridSearchCV(RandomForestClassifier(random_state=42, n_jobs=-1),
                      {'n_estimators': [100, 300], 'max_depth': [None, 5, 10], 'min_samples_leaf': [1, 5]},
                      scoring='f1', cv=StratifiedKFold(5, shuffle=True, random_state=42))
    gs.fit(X[itr], ytr)
    best = gs.best_estimator_
    print(name, '| so dac trung:', len(cols), '| best params:', gs.best_params_)
    cal = CalibratedClassifierCV(best, method='sigmoid', cv=5).fit(X[itr], ytr)
    pte = cal.predict_proba(X[ite])[:, 1]
    pcv = cross_val_predict(CalibratedClassifierCV(best, method='sigmoid', cv=5), X[itr], ytr,
                            cv=StratifiedKFold(5, shuffle=True, random_state=7), method='predict_proba')[:, 1]
    ths = np.round(np.arange(0.05, 0.96, 0.01), 2)
    f1s = [met(ytr, (pcv >= t).astype(int))['F1'] for t in ths]
    t_f1 = float(ths[int(np.argmax(f1s))])
    for t, tn in ((0.30, 'nguong 0.30 (theo bai)'), (t_f1, 'nguong max F1 tren train-CV')):
        rows.append(dict(model=name + ' | ' + tn, threshold=t, **met(yte, (pte >= t).astype(int))))

for name, cols in SETS:
    run(cols, name)

res = pd.DataFrame(rows)
print(res.to_string(index=False))
print('BAI BAO cong bo: Precision 0.752 | Recall 0.943 | F1 0.837 | FPR 0.332 (pham vi do khong neu ro)')
res.to_csv('results/rf_reproduction_fsb_v1.csv', index=False, encoding='utf-8-sig')
