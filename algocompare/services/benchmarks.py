import hashlib
import json
import statistics
import time
import tracemalloc

from flask import current_app

from ..extensions import db
from ..models import BenchmarkBatch, BenchmarkResult, StorageSettings, utcnow
from .catalog import read_numeric_values
from .documents import document_store


def merge_sort(values):
    source = list(values)
    target = source.copy()
    width = 1
    size = len(source)
    while width < size:
        for left in range(0, size, width * 2):
            middle = min(left + width, size)
            right = min(left + width * 2, size)
            i, j, out = left, middle, left
            while i < middle and j < right:
                if source[i] <= source[j]:
                    target[out] = source[i]
                    i += 1
                else:
                    target[out] = source[j]
                    j += 1
                out += 1
            while i < middle:
                target[out] = source[i]
                i += 1
                out += 1
            while j < right:
                target[out] = source[j]
                j += 1
                out += 1
        source, target = target, source
        width *= 2
    return source


def quick_sort(values):
    array = list(values)
    if len(array) < 2:
        return array
    stack = [(0, len(array) - 1)]
    while stack:
        low, high = stack.pop()
        while low < high:
            mid = (low + high) // 2
            pivot = sorted((array[low], array[mid], array[high]))[1]
            lt, i, gt = low, low, high
            while i <= gt:
                if array[i] < pivot:
                    array[lt], array[i] = array[i], array[lt]
                    lt += 1
                    i += 1
                elif array[i] > pivot:
                    array[i], array[gt] = array[gt], array[i]
                    gt -= 1
                else:
                    i += 1
            left_size, right_size = lt - low, high - gt
            if left_size < right_size:
                if gt + 1 < high:
                    stack.append((gt + 1, high))
                high = lt - 1
            else:
                if low < lt - 1:
                    stack.append((low, lt - 1))
                low = gt + 1
    return array


def moving_average_naive(values, window):
    result = []
    for index in range(len(values)):
        start = max(0, index - window + 1)
        section = values[start:index + 1]
        result.append(sum(section) / len(section))
    return result


def moving_average_prefix(values, window):
    result = []
    prefix = [0.0]
    for value in values:
        prefix.append(prefix[-1] + value)
    for end in range(1, len(prefix)):
        start = max(0, end - window)
        result.append((prefix[end] - prefix[start]) / (end - start))
    return result


OPERATIONS = {
    "sort": {
        "title": "Сортировка измерений",
        "description": "Упорядочивание числовых результатов обработки.",
        "algorithms": [
            {"id": "timsort", "name": "Встроенная сортировка Python (Timsort)", "complexity": "O(n log n)"},
            {"id": "merge_sort", "name": "Сортировка слиянием", "complexity": "O(n log n)"},
            {"id": "quick_sort", "name": "Итеративная быстрая сортировка", "complexity": "O(n log n) в среднем"},
        ],
    },
    "smooth": {
        "title": "Сглаживание временного ряда",
        "description": "Скользящее среднее: прямое суммирование окна и префиксные суммы.",
        "algorithms": [
            {"id": "naive_window", "name": "Прямое суммирование окна", "complexity": "O(n × w)"},
            {"id": "prefix_window", "name": "Префиксные суммы", "complexity": "O(n)"},
        ],
    },
    "lookup": {
        "title": "Поиск значений измерений",
        "description": "Проверка набора запросов полным просмотром и через хеш-индекс.",
        "algorithms": [
            {"id": "linear_scan", "name": "Линейный просмотр", "complexity": "O(n × q)"},
            {"id": "hash_index", "name": "Построение хеш-индекса и поиск", "complexity": "O(n + q) в среднем"},
        ],
    },
}


def _execute(algorithm, values, window, queries):
    if algorithm == "timsort":
        return sorted(values)
    if algorithm == "merge_sort":
        return merge_sort(values)
    if algorithm == "quick_sort":
        return quick_sort(values)
    if algorithm == "naive_window":
        return moving_average_naive(values, window)
    if algorithm == "prefix_window":
        return moving_average_prefix(values, window)
    if algorithm == "linear_scan":
        return [any(value == query for value in values) for query in queries]
    if algorithm == "hash_index":
        index = set(values)
        return [query in index for query in queries]
    raise ValueError("Неизвестный алгоритм.")


def _canonical(value):
    if isinstance(value, list):
        return [_canonical(x) for x in value]
    if isinstance(value, float):
        return round(value, 9)
    if isinstance(value, (int, str, bool)) or value is None:
        return value
    return str(value)


def _digest(value):
    encoded = json.dumps(_canonical(value), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def run_comparison(dataset, column, operation, algorithm_ids, repeats=3, window=20, query_count=100, user_id=None):
    if operation not in OPERATIONS:
        raise ValueError("Выберите один из доступных видов обработки.")
    allowed = {item["id"]: item for item in OPERATIONS[operation]["algorithms"]}
    algorithms = list(dict.fromkeys(a for a in algorithm_ids if a in allowed))
    if len(algorithms) < 2:
        raise ValueError("Для сравнения выберите не менее двух алгоритмов.")
    repeats = max(1, min(int(repeats), 7))
    window = max(2, min(int(window), 10000))
    values = read_numeric_values(dataset, column)
    if operation == "smooth" and window > len(values):
        window = len(values)
    if operation == "lookup":
        step = max(1, len(values) // max(1, query_count))
        queries = values[::step][:max(1, min(query_count, 5000))]
        if values and values[-1] not in queries:
            queries.append(values[-1])
    else:
        queries = []
    if operation == "sort":
        reference = sorted(values)
    elif operation == "smooth":
        reference = moving_average_prefix(values, window)
    else:
        lookup = set(values)
        reference = [query in lookup for query in queries]
    reference_digest = _digest(reference)
    settings = StorageSettings.query.first()
    power_w = settings.cpu_power_watts if settings else 65.0
    carbon_factor = settings.carbon_g_per_kwh if settings else 350.0
    raw_results = []
    for algorithm in algorithms:
        elapsed_samples, cpu_samples, memory_samples = [], [], []
        output = None
        for _ in range(repeats):
            source = values.copy()
            tracemalloc.start()
            wall_start = time.perf_counter()
            cpu_start = time.process_time()
            output = _execute(algorithm, source, window, queries)
            cpu_samples.append(max(0.0, time.process_time() - cpu_start))
            elapsed_samples.append(max(0.0, time.perf_counter() - wall_start))
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            memory_samples.append(peak)
        digest = _digest(output)
        raw_results.append({
            "algorithm": algorithm,
            "display_name": allowed[algorithm]["name"],
            "complexity": allowed[algorithm]["complexity"],
            "elapsed_ms": statistics.median(elapsed_samples) * 1000,
            "cpu_ms": statistics.median(cpu_samples) * 1000,
            "peak_memory_bytes": int(statistics.median(memory_samples)),
            "verified": digest == reference_digest,
            "result_digest": digest,
            "samples": {"elapsed_ms": [round(x * 1000, 5) for x in elapsed_samples], "cpu_ms": [round(x * 1000, 5) for x in cpu_samples], "peak_memory_bytes": [int(x) for x in memory_samples]},
        })
    if not all(row["verified"] for row in raw_results):
        raise RuntimeError("Контрольный результат алгоритма не совпал с эталоном. Сравнение не сохранено.")
    max_time = max((x["elapsed_ms"] for x in raw_results), default=0) or 1
    max_memory = max((x["peak_memory_bytes"] for x in raw_results), default=0) or 1
    max_cpu = max((x["cpu_ms"] for x in raw_results), default=0) or 1
    weights = [settings.weight_time, settings.weight_memory, settings.weight_energy] if settings else [0.4, 0.3, 0.3]
    total_weight = sum(weights) or 1
    weights = [w / total_weight for w in weights]
    for row in raw_results:
        row["energy_joules"] = row["cpu_ms"] / 1000 * power_w
        row["energy_kwh"] = row["energy_joules"] / 3_600_000
        row["carbon_grams"] = row["energy_kwh"] * carbon_factor
        row["resource_score"] = max(0, min(100, 100 * sum(w * (1 - value / maximum) for w, value, maximum in zip(weights, [row["elapsed_ms"], row["peak_memory_bytes"], row["cpu_ms"]], [max_time, max_memory, max_cpu]))))
    batch = BenchmarkBatch(
        id=__import__("uuid").uuid4().hex,
        dataset_id=dataset.id,
        operation=operation,
        input_size=len(values),
        input_bytes=dataset.size_bytes,
        repeats=repeats,
        window_size=window,
        query_count=len(queries),
        creator_id=user_id or dataset.creator_id,
        created_at=utcnow(),
        summary_json=json.dumps({"column": column, "operation_title": OPERATIONS[operation]["title"], "weights": dict(zip(("time", "memory", "cpu"), weights))}, ensure_ascii=False),
    )
    db.session.add(batch)
    for row in raw_results:
        samples_json = json.dumps(row.pop("samples"), ensure_ascii=False)
        db.session.add(BenchmarkResult(batch=batch, **row, samples_json=samples_json))
    dataset.last_accessed_at = utcnow()
    db.session.flush()
    document_store().put(batch.id, {
        "batch_id": batch.id,
        "dataset": dataset.name,
        "operation": OPERATIONS[operation]["title"],
        "input_size": len(values),
        "created_at": batch.created_at.isoformat(),
        "results": [{k: r[k] for k in ("algorithm", "display_name", "elapsed_ms", "cpu_ms", "peak_memory_bytes", "energy_joules", "resource_score", "verified")} for r in raw_results],
    })
    return batch
