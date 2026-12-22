"""Проверка расчета по приложенным измерениям. Зависимостей, кроме Python, нет."""
import csv
import hashlib
import json
from pathlib import Path
from statistics import median


def main():
    directory = Path(__file__).resolve().parent
    data = json.loads((directory / 'lookup_results.json').read_text(encoding='utf-8'))
    source = directory / 'lab_readings.csv'
    if not source.exists():
        source = directory / 'data/samples/lab_readings.csv'
    assert data['csv_sha256'] == hashlib.sha256(source.read_bytes()).hexdigest()
    with source.open(encoding='utf-8-sig', newline='') as stream:
        base = [float(r['temperature_c']) for r in csv.DictReader(stream)]
    assert len(base) == 1200 and len(set(base)) == 1166
    assert round(sum(base[1:21])/20, 6) == 21.587695
    assert len(data['samples']) == 84 and all(s['verified'] for s in data['samples'])
    row = (base * 42)[:50000]
    queries = row[::500] + [row[-1]]
    assert data['base_queries'] == queries
    assert [a['misses'] for a in data['summary']] == [0, 1, 2, 5, 10, 101]
    print('k   Сравнений  Просмотр, мс    Индекс, мс     Побед просмотра из 7')
    for s in data['summary']:
        k = s['misses']
        count = k * len(row) + sum(row.index(t)+1 for t in queries[k:])
        assert count == s['comparisons']
        values = {}
        for alg in ('linear_scan','hash_index'):
            runs = [r for r in data['samples'] if r['misses']==k and r['algorithm']==alg]
            assert [r['trial'] for r in runs] == list(range(1,8))
            t = [r['wall_ms'] for r in runs]
            for field, f in [('min_ms',min), ('max_ms',max), ('median_ms',median)]:
                assert s[alg][field] == f(t)
            values[alg] = t
        l, h = values['linear_scan'], values['hash_index']
        wins = sum(a < b for a,b in zip(l,h))
        print(f'{k:<4}{count:>9}{median(l):>14.3f}{median(h):>14.3f}{wins:>16}')
    print('Проверено 84 запуска. Расчеты совпадают с протоколом.')


if __name__ == '__main__':
    main()

