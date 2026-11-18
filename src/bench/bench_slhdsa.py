import csv
import os
import platform
import re
import statistics
import sys
import time

import oqs

OUT = sys.argv[1] if len(sys.argv) > 1 else 'results/slhdsa.csv'
RAW = OUT.replace('.csv', '_raw.csv')
MSG = bytes(range(256)) * 4  # 1 Kio, identique pour tous les essais
NAME_FILTER = 'SLH_DSA_PURE'
NIST_LEVEL = {128: 1, 192: 3, 256: 5}


def measure(fn, min_n=10, max_n=500, budget_s=20.0, warmup=2):
    # Appelle fn() plusieurs fois et renvoie les durées en millisecondes
    for _ in range(warmup):
        fn()
    samples = []
    start = time.perf_counter()
    while len(samples) < max_n and (len(samples) < min_n or time.perf_counter() - start < budget_s):
        t0 = time.perf_counter_ns()
        fn()
        samples.append((time.perf_counter_ns() - t0) / 1e6)
    return samples


def summarize(samples):
    s = sorted(samples)
    return {
        'n': len(s),
        'mean_ms': statistics.fmean(s),
        'median_ms': statistics.median(s),
        'stdev_ms': statistics.stdev(s) if len(s) > 1 else 0.0,
        'p95_ms': s[int(0.95 * (len(s) - 1))],
        'min_ms': s[0],
    }


def describe(alg):
    m = re.search(r'(128|192|256)([sf])', alg, re.IGNORECASE)
    bits, variant = int(m.group(1)), m.group(2).lower()
    return {
        'algorithm': alg,
        'family': 'SLH-DSA',
        'security_bits': bits,
        'nist_level': NIST_LEVEL[bits],
        'hash': 'SHAKE' if 'SHAKE' in alg.upper() else 'SHA2',
        'variant': variant,
    }


def bench_one(alg, raw_rows):
    rows = []
    with oqs.Signature(alg) as signer, oqs.Signature(alg) as verifier:
        pk = signer.generate_keypair()
        sig = signer.sign(MSG)
        assert verifier.verify(MSG, sig, pk), 'vérification initiale échouée'
        sizes = {
            'pk_bytes': len(pk),
            'sk_bytes': len(signer.export_secret_key()),
            'sig_bytes': len(sig),
        }
        ops = {
            'keygen': signer.generate_keypair,
            'sign': lambda: signer.sign(MSG),
            'verify': lambda: verifier.verify(MSG, sig, pk),
        }
        for op, fn in ops.items():
            samples = measure(fn)
            raw_rows.extend({'algorithm': alg, 'op': op, 'ms': x} for x in samples)
            row = {**describe(alg), **sizes, 'op': op, **summarize(samples)}
            rows.append(row)
            print(f'{alg:34s} {op:7s} n={row["n"]:4d} median={row["median_ms"]:10.3f} ms')
    return rows


def main():
    os.makedirs(os.path.dirname(OUT) or '.', exist_ok=True)
    algs = sorted(a for a in oqs.get_enabled_sig_mechanisms() if NAME_FILTER.upper() in a.upper())
    if not algs:
        raise SystemExit('Aucun algorithme ne correspond à NAME_FILTER')
    rows, raw_rows = [], []
    for alg in algs:
        rows.extend(bench_one(alg, raw_rows))
    with open(OUT, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    with open(RAW, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['algorithm', 'op', 'ms'])
        writer.writeheader()
        writer.writerows(raw_rows)
    print('Écrit', OUT, 'et', RAW, '|', platform.platform())


if __name__ == '__main__':
    main()
