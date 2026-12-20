import re, collections
import xml.etree.ElementTree as ET
import pandas as pd

pat = re.compile(r'BenchmarkTest\d{5}')
ft = pd.read_csv('results/feature_table_v1.csv', encoding='utf-8-sig')
flag = dict(zip(ft['TestName'], ft['semgrep_flag']))
y = dict(zip(ft['TestName'], ft['y']))

root = None
types = collections.Counter(); cats = collections.Counter(); prios = collections.Counter(); ranks = collections.Counter()
tcs = set(); n = 0; first = None; no_tc = 0
for ev, el in ET.iterparse('BenchmarkJava/target/spotbugsXml.xml', events=('end',)):
    tag = el.tag.split('}')[-1]
    if tag == 'BugInstance':
        n += 1
        types[el.get('type')] += 1; cats[el.get('category')] += 1
        prios[el.get('priority')] += 1; ranks[el.get('rank')] += 1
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
            tcs.add(m.group(0))
        else:
            no_tc += 1
        if first is None:
            first = ET.tostring(el, encoding='unicode')[:1800]
        el.clear()
    elif tag == 'BugCollection':
        root = el.attrib
print('BugCollection attrs:', {k: root[k] for k in list(root)[:6]} if root else None)
print('So BugInstance:', n, '| khong gan testcase:', no_tc)
print('So testcase co finding (FindSecBugs):', len(tcs))
print('category:', cats.most_common(6))
print('priority:', prios.most_common(), '| rank (top):', sorted(ranks.items(), key=lambda kv: -kv[1])[:6])
print('So loai bug type:', len(types), '| top:', types.most_common(14))
# do chinh xac co ban cua FindSecBugs 'bat ky finding' tren toan bo dataset
tp = sum(1 for t in y if t in tcs and y[t] == 1); fp = sum(1 for t in y if t in tcs and y[t] == 0)
fn = sum(1 for t in y if t not in tcs and y[t] == 1); tn = sum(1 for t in y if t not in tcs and y[t] == 0)
P = tp / (tp + fp) if tp + fp else 0; R = tp / (tp + fn) if tp + fn else 0
print('FindSecBugs bat ky finding / toan bo dataset:', dict(TP=tp, FP=fp, FN=fn, TN=tn, Precision=round(P, 4), Recall=round(R, 4), F1=round(2 * P * R / (P + R), 4) if P + R else 0, Specificity=round(tn / (tn + fp), 4) if tn + fp else 0))
both = sum(1 for t in y if (t in tcs) and flag.get(t) == 1)
print('Testcase ca Semgrep va FindSecBugs co finding:', both)
print('--- vi du BugInstance dau tien:')
print(first)
