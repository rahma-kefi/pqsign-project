import glob
import os

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import pandas as pd
from matplotlib.patches import Patch

COLORS = {'SLH-DSA': 'tab:blue', 'ECDSA': 'tab:green', 'RSA': 'tab:red'}
KEYS = ['algorithm', 'family', 'security_bits', 'nist_level', 'hash', 'variant', 'op']


def load_runs(pattern):
    files = [f for f in sorted(glob.glob(pattern)) if not f.endswith('_raw.csv')]
    runs = pd.concat([pd.read_csv(f) for f in files], ignore_index=True)
    return runs.groupby(KEYS, dropna=False, as_index=False).agg(
        pk_bytes=('pk_bytes', 'median'),
        sk_bytes=('sk_bytes', 'median'),
        sig_bytes=('sig_bytes', 'median'),
        median_ms=('median_ms', 'median'),
        spread_ms=('median_ms', lambda s: s.max() - s.min()),
        n=('n', 'sum'))


def bar_chart(df, op, column, ylabel, fname, err=None):
    d = df[df['op'] == op].sort_values(['security_bits', 'family', 'algorithm'])
    fig, ax = plt.subplots(figsize=(11, 5))
    ax.bar(d['algorithm'], d[column], yerr=d[err] if err else None,
           color=[COLORS[f] for f in d['family']])
    ax.set_yscale('log')
    ax.set_ylabel(ylabel)
    ax.legend(handles=[Patch(color=c, label=f) for f, c in COLORS.items()])
    plt.xticks(rotation=60, ha='right')
    fig.tight_layout()
    fig.savefig(fname, dpi=200)
    plt.close(fig)


def tradeoff(df, fname):
    d = df[(df['op'] == 'sign') & (df['family'] == 'SLH-DSA')]
    fig, ax = plt.subplots(figsize=(7, 5))
    for _, r in d.iterrows():
        ax.scatter(r['sig_bytes'], r['median_ms'], marker='o' if r['variant'] == 's' else 's')
        ax.annotate(str(int(r['security_bits'])) + r['variant'] + ' ' + r['hash'],
                    (r['sig_bytes'], r['median_ms']), fontsize=7)
    ax.set_xscale('log')
    ax.set_yscale('log')
    ax.set_xlabel('Taille de signature (octets)')
    ax.set_ylabel('Temps de signature, médiane (ms)')
    fig.tight_layout()
    fig.savefig(fname, dpi=200)
    plt.close(fig)


if __name__ == '__main__':
    os.makedirs('results/figures', exist_ok=True)
    df = pd.concat([load_runs('results/slhdsa_run*.csv'),
                    load_runs('results/classical_run*.csv')], ignore_index=True)
    df.to_csv('results/all.csv', index=False)
    fig = 'results/figures/'
    bar_chart(df, 'sign', 'sig_bytes', 'Taille de signature (octets)', fig + 'sig_size.png')
    bar_chart(df, 'sign', 'pk_bytes', 'Taille de clé publique (octets)', fig + 'pk_size.png')
    bar_chart(df, 'keygen', 'median_ms', 'Génération de clés, médiane (ms)', fig + 'keygen.png', 'spread_ms')
    bar_chart(df, 'sign', 'median_ms', 'Signature, médiane (ms)', fig + 'sign.png', 'spread_ms')
    bar_chart(df, 'verify', 'median_ms', 'Vérification, médiane (ms)', fig + 'verify.png', 'spread_ms')
    tradeoff(df, fig + 'tradeoff_s_vs_f.png')
    print('Figures écrites dans', fig)
