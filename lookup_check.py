"""Контрольный опыт к разделу 2.12. Запуск из корневого каталога проекта."""
import csv
import hashlib
import json
import platform
import statistics
import sys
import time
import tracemalloc
from pathlib import Path


def main():
    root = Path.cwd()
    source = root / 'data/samples/lab_readings.csv'
    if not source.is_file():
        raise SystemExit('Запустите программу из корневого каталога проекта.')
    sys.path.insert(0, str(root))
    from algocompare.services.benchmarks import _execute
    with source.open(encoding='utf-8-sig', newline='') as stream:
        base = [float(r['temperature_c']) for r in csv.DictReader(stream)]
    n = 50_000
    row = (base * ((n + len(base) - 1) // len(base)))[:n]
    first = {}
    for i, t in enumerate(row, start=1):
        first.setdefault(t, i)
    original = row[::n // 100][:100]
    if row[-1] not in original:
        original.append(row[-1])
    assert len(original) == 101 and max(row) < 23
    cases = {}
    for k in (0, 1, 2, 5, 10, 101):
        queries = [round(23 + i / 100, 2) for i in range(k)] + original[k:]
        expected = [q in first for q in queries]
        assert expected.count(False) == k
        cases[k] = (queries, expected, sum(first.get(q, n) for q in queries))

    names = ('linear_scan', 'hash_index')
    repeats = 7
    samples = []
    for trial in range(1, repeats + 1):
        group = list(cases.items())
        if trial % 2 == 0:
            group.reverse()
        for k, (queries, expected, count) in group:
            for name in (names if trial % 2 else names[::-1]):
                values = row.copy()
                tracemalloc.start()
                try:
                    t0, c0 = time.perf_counter(), time.process_time()
                    result = _execute(name, values, 20, queries)
                    cpu_ms = (time.process_time() - c0) * 1000
                    wall_ms = (time.perf_counter() - t0) * 1000
                    peak = tracemalloc.get_traced_memory()[1]
                finally:
                    tracemalloc.stop()
                if result != expected:
                    raise ValueError(f'Ответ не совпал с эталоном при k={k}: {name}')
                samples.append(dict(trial=trial, misses=k, algorithm=name,
                                    wall_ms=wall_ms, cpu_ms=cpu_ms,
                                    peak_bytes=peak, verified=result == expected))
    summary = []
    for k, (queries, _, count) in cases.items():
        entry = dict(misses=k, queries=len(queries), distinct=len(set(queries)),
                     comparisons=count)
        for name in names:
            times = [s['wall_ms'] for s in samples if s['misses'] == k and s['algorithm'] == name]
            entry[name] = dict(median_ms=statistics.median(times), min_ms=min(times),
                               max_ms=max(times))
        summary.append(entry)
        print(k, count, *(round(entry[name]['median_ms'], 3) for name in names))
    report = dict(python=sys.version, platform=platform.platform(), n=n,
                  csv_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
                  code_sha256=hashlib.sha256((root / 'algocompare/services/benchmarks.py').read_bytes()).hexdigest(),
                  repeats=repeats, base_queries=original, summary=summary, samples=samples)
    path = Path(__file__).with_name('lookup_results.json')
    if path.exists():
        path = path.with_name('lookup_repeat_' + str(time.time_ns()) + '.json')
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print(path)


if __name__ == '__main__':
    main()

