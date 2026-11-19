import sys

import pandas as pd

prefix = sys.argv[1] if len(sys.argv) > 1 else 'slhdsa'
runs = [pd.read_csv(f'results/{prefix}_run{i}.csv') for i in (1, 2, 3)]
d = pd.concat(
    [r.set_index(['algorithm', 'op'])['median_ms'].rename(f'run{i + 1}')
     for i, r in enumerate(runs)], axis=1)
d['ecart_%'] = (d.max(axis=1) - d.min(axis=1)) / d.median(axis=1) * 100
print(d.round(3).to_string())

s = runs[0].drop_duplicates('algorithm').set_index('algorithm')
print(s[['pk_bytes', 'sk_bytes', 'sig_bytes']])
