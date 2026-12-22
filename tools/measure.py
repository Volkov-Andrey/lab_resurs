"""Reproduce the standalone benchmark protocol used in the explanatory note."""
import argparse
import csv
import hashlib
import json
import os
import platform
import statistics
import sys
import time
import tracemalloc
from pathlib import Path

from algocompare.services.benchmarks import OPERATIONS, _canonical, _execute


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sizes", nargs="+", type=int, default=[1200, 10000, 50000])
    parser.add_argument("--repeats", type=int, default=7)
    args = parser.parse_args()
    if not 1 <= args.repeats <= 7 or any(n < 2 for n in args.sizes):
        parser.error("Размеры должны быть не меньше 2, число повторов от 1 до 7.")
    source = Path(__file__).resolve().parents[1] / "data/samples/lab_readings.csv"
    with source.open(encoding="utf-8-sig", newline="") as stream:
        base = [float(row["temperature_c"]) for row in csv.DictReader(stream)]
    results = []
    for size in args.sizes:
        values = (base * ((size + len(base) - 1) // len(base)))[:size]
        queries = values[::max(1, len(values) // 100)][:100]
        if values[-1] not in queries:
            queries.append(values[-1])
        references = {
            "sort": sorted(values),
            "smooth": _execute("prefix_window", values, 20, []),
            "lookup": _execute("hash_index", values, 20, queries),
        }
        for operation, spec in OPERATIONS.items():
            for algorithm in spec["algorithms"]:
                wall, cpu, memory = [], [], []
                for _ in range(args.repeats):
                    copied = values.copy()
                    tracemalloc.start()
                    try:
                        w0, c0 = time.perf_counter(), time.process_time()
                        output = _execute(algorithm["id"], copied, 20, queries)
                        cpu.append(time.process_time() - c0)
                        wall.append(time.perf_counter() - w0)
                        memory.append(tracemalloc.get_traced_memory()[1])
                    finally:
                        tracemalloc.stop()
                    if _canonical(output) != _canonical(references[operation]):
                        raise RuntimeError(f"Ошибка результата {algorithm['id']}")
                results.append({"n": size, "operation": operation, "algorithm": algorithm["id"],
                                "wall_ms": statistics.median(wall) * 1000,
                                "cpu_ms": statistics.median(cpu) * 1000,
                                "peak_bytes": int(statistics.median(memory)), "verified": True})
    print(json.dumps({"python": sys.version, "platform": platform.platform(),
                      "processor": platform.processor(), "logical_cpus": os.cpu_count(),
                      "sample_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                      "repeats": args.repeats, "window": 20, "results": results},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
