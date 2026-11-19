import statistics
import time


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
