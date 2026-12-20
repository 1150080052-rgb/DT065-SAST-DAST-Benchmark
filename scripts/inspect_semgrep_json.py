import json, re, collections, glob
import pandas as pd

pat = re.compile(r'BenchmarkTest\d{5}')
ft = pd.read_csv('results/feature_table_v1.csv', encoding='utf-8-sig')
flag = dict(zip(ft['TestName'], ft['semgrep_flag']))
print('feature_table: testcase co semgrep_flag=1:', int(ft['semgrep_flag'].sum()))

for f in ['results/semgrep_pilot.json', 'results/semgrep_repeat_1.json',
          'results/semgrep_repeat_2.json', 'results/semgrep_repeat_3.json', 'results/demo_semgrep.json']:
    raw = open(f, 'rb').read()
    d = None
    for enc in ('utf-8-sig', 'utf-16'):
        try:
            d = json.loads(raw.decode(enc)); break
        except Exception:
            pass
    if d is None:
        print(f, '-> khong doc duoc'); continue
    res = d.get('results', [])
    tcs = set()
    for r in res:
        m = pat.search(r.get('path', ''))
        if m:
            tcs.add(m.group(0))
    both = sum(1 for t in tcs if flag.get(t) == 1)
    print(f, '| findings:', len(res), '| testcase co finding:', len(tcs),
          '| trung voi semgrep_flag=1:', both, '| version:', d.get('version'))

d = json.loads(open('results/semgrep_repeat_1.json', 'rb').read().decode('utf-8-sig'))
r0 = d['results'][0]
print('khoa result:', sorted(r0.keys()))
print('khoa extra:', sorted(r0['extra'].keys()))
print('khoa metadata:', sorted((r0['extra'].get('metadata') or {}).keys()))
print('vi du check_id:', r0['check_id'])
print('severity:', collections.Counter(r['extra'].get('severity') for r in d['results']))
print('so check_id khac nhau:', len(set(r['check_id'] for r in d['results'])))
print('top check_id:', collections.Counter(r['check_id'].split('.')[-1] for r in d['results']).most_common(8))
print('khoa cap cao nhat:', sorted(d.keys()))
