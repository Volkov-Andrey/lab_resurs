import csv
import hashlib
import io
import json
import math
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import current_app

from ..extensions import db
from ..models import Dataset, RetentionRule, StorageSettings, utcnow
from .crypto import decrypt_bytes, encrypt_bytes

ALLOWED_SUFFIXES = {".csv"}


def _file_owner(path):
    """Return the filesystem owner where the operating system exposes it."""
    try:
        if os.name != "nt":
            import pwd
            return pwd.getpwuid(path.stat().st_uid).pw_name
        import ctypes
        from ctypes import wintypes
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        pointer = ctypes.c_void_p
        advapi.GetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD,
            ctypes.POINTER(pointer), pointer, pointer, pointer, ctypes.POINTER(pointer)]
        advapi.GetNamedSecurityInfoW.restype = wintypes.DWORD
        advapi.LookupAccountSidW.argtypes = [wintypes.LPCWSTR, pointer, wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD)]
        kernel.LocalFree.argtypes = [pointer]
        owner, descriptor = pointer(), pointer()
        result = advapi.GetNamedSecurityInfoW(str(path), 1, 1, ctypes.byref(owner), None, None, None, ctypes.byref(descriptor))
        if result:
            return "Не определён"
        try:
            n, d, use = wintypes.DWORD(0), wintypes.DWORD(0), wintypes.DWORD()
            advapi.LookupAccountSidW(None, owner, None, ctypes.byref(n), None, ctypes.byref(d), ctypes.byref(use))
            if not n.value:
                return "Не определён"
            name, domain = ctypes.create_unicode_buffer(n.value), ctypes.create_unicode_buffer(max(1, d.value))
            if advapi.LookupAccountSidW(None, owner, name, ctypes.byref(n), domain, ctypes.byref(d), ctypes.byref(use)):
                return f"{domain.value}\\{name.value}" if domain.value else name.value
        finally:
            kernel.LocalFree(descriptor)
    except (OSError, KeyError, ImportError, AttributeError):
        pass
    return "Не определён"


def preserve_version(dataset, user):
    """Keep the previous content as an independently addressable archived version."""
    stem = Path(dataset.name).stem[:210]
    number = 1
    while Dataset.query.filter_by(name=f"{stem}_v{number}.csv").first():
        number += 1
    try:
        metadata = json.loads(dataset.metadata_json or "{}")
    except json.JSONDecodeError:
        metadata = {}
    metadata.update({"version_of": dataset.id, "version_number": number})
    previous = Dataset(name=f"{stem}_v{number}.csv", category=dataset.category,
        source_type=dataset.source_type, source_path=None, media_type=dataset.media_type,
        size_bytes=dataset.size_bytes, checksum_sha256=dataset.checksum_sha256,
        owner_name=dataset.owner_name, creator_id=dataset.creator_id, created_at=dataset.created_at,
        updated_at=utcnow(), last_accessed_at=dataset.last_accessed_at,
        retention_until=dataset.retention_until, state="archived",
        encrypted_payload=dataset.encrypted_payload, metadata_json=json.dumps(metadata, ensure_ascii=False))
    db.session.add(previous)
    db.session.flush()
    return previous


def _csv_text_and_dialect(payload: bytes):
    text = payload.decode("utf-8-sig")
    try:
        dialect = csv.Sniffer().sniff(text[:8192], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    return text, dialect


def dataset_fields(payload: bytes) -> list[str]:
    try:
        text, dialect = _csv_text_and_dialect(payload)
        reader = csv.reader(io.StringIO(text), dialect=dialect)
        headers = next(reader, [])
        return [str(h).strip() for h in headers if str(h).strip()]
    except (UnicodeDecodeError, csv.Error):
        return []


def numeric_columns(payload: bytes, max_rows: int = 10000) -> list[str]:
    try:
        text, dialect = _csv_text_and_dialect(payload)
        reader = csv.DictReader(io.StringIO(text), dialect=dialect)
        if reader.fieldnames:
            reader.fieldnames = [field.strip() if field else field for field in reader.fieldnames]
        fields = [f for f in (reader.fieldnames or []) if f]
        counters = {field: 0 for field in fields}
        invalid = {field: 0 for field in fields}
        for idx, row in enumerate(reader):
            if idx >= max_rows:
                break
            for field in fields:
                value = (row.get(field) or "").strip().replace(",", ".")
                if not value:
                    invalid[field] += 1
                    continue
                try:
                    if not math.isfinite(float(value)):
                        raise ValueError
                    counters[field] += 1
                except ValueError:
                    invalid[field] += 1
        return [f for f in fields if counters[f] and invalid[f] <= max(2, counters[f] // 100)]
    except (UnicodeDecodeError, csv.Error):
        return []


def read_numeric_values(dataset: Dataset, column: str) -> list[float]:
    if dataset.state == "deleted" or dataset.encrypted_payload is None:
        raise ValueError("Содержимое набора удалено или недоступно для обработки.")
    payload = decrypt_bytes(dataset.encrypted_payload)
    try:
        text, dialect = _csv_text_and_dialect(payload)
        reader = csv.DictReader(io.StringIO(text), dialect=dialect)
        if reader.fieldnames:
            reader.fieldnames = [field.strip() if field else field for field in reader.fieldnames]
        if column not in (reader.fieldnames or []):
            raise ValueError("Выбранный числовой столбец отсутствует в файле.")
        values = []
        for row_number, row in enumerate(reader, 2):
            raw = (row.get(column) or "").strip().replace(",", ".")
            if not raw:
                continue
            try:
                value = float(raw)
            except ValueError:
                continue
            if not math.isfinite(value):
                raise ValueError(f"Значение в строке {row_number} не является конечным числом.")
            values.append(value)
            if len(values) > current_app.config["MAX_BENCHMARK_ROWS"]:
                raise ValueError(f"Для измерения допускается не более {current_app.config['MAX_BENCHMARK_ROWS']:,} значений.")
        if len(values) < 2:
            raise ValueError("В выбранном столбце найдено меньше двух числовых значений.")
        return values
    except UnicodeDecodeError as exc:
        raise ValueError("Файл должен быть сохранён в кодировке UTF-8.") from exc


def inspect_quality(dataset):
    if not dataset.encrypted_payload:
        raise ValueError("Содержимое набора недоступно.")
    text, dialect = _csv_text_and_dialect(decrypt_bytes(dataset.encrypted_payload))
    reader = csv.reader(io.StringIO(text), dialect=dialect)
    headers = [field.strip() for field in next(reader, [])]
    numeric = set(numeric_columns(decrypt_bytes(dataset.encrypted_payload)))
    rows = missing = malformed = nonfinite = invalid_numeric = 0
    for row in reader:
        rows += 1
        malformed += len(row) != len(headers)
        for index, field in enumerate(headers):
            value = row[index].strip() if index < len(row) else ""
            if not value:
                missing += 1
            elif field in numeric:
                try:
                    number = float(value.replace(",", "."))
                    nonfinite += not math.isfinite(number)
                except ValueError:
                    invalid_numeric += 1
    return {"rows": rows, "columns": len(headers), "empty_headers": headers.count(""),
            "duplicate_headers": len(headers) - len(set(headers)), "missing_cells": missing,
            "malformed_rows": malformed, "nonfinite_values": nonfinite,
            "invalid_numeric_values": invalid_numeric, "checked_at": utcnow().isoformat(),
            "passed": bool(rows and headers and not (headers.count("") or len(headers) - len(set(headers))
                or missing or malformed or nonfinite or invalid_numeric))}


def ingest_dataset(name: str, payload: bytes, category: str, source_type: str, user, source_path: str | None = None, extra: dict | None = None, created_at=None, last_accessed_at=None) -> Dataset:
    name = Path(name).name.replace("\r", "").replace("\n", "").strip()[:240]
    if not name or Path(name).suffix.lower() not in ALLOWED_SUFFIXES:
        raise ValueError("Поддерживаются только файлы CSV.")
    if not payload:
        raise ValueError("Файл пуст.")
    if len(payload) > current_app.config["MAX_CONTENT_LENGTH"]:
        raise ValueError("Размер файла превышает установленный предел.")
    headers = dataset_fields(payload)
    if not headers:
        raise ValueError("Не удалось прочитать заголовки CSV. Проверьте формат файла.")
    digest = hashlib.sha256(payload).hexdigest()
    rule = RetentionRule.query.filter_by(category=category).first()
    retention_until = (created_at or utcnow()) + timedelta(days=rule.retention_days if rule else 365)
    metadata = {
        "columns": headers,
        "numeric_columns": numeric_columns(payload),
        "row_count_estimate": max(0, payload.count(b"\n") - 1),
        "source": source_type,
    }
    if extra:
        metadata.update(extra)
    dataset = Dataset(
        name=name,
        category=category,
        source_type=source_type,
        source_path=source_path,
        media_type="text/csv; charset=utf-8",
        size_bytes=len(payload),
        checksum_sha256=digest,
        owner_name=user.username if user else "system",
        creator_id=user.id if user else None,
        created_at=created_at or utcnow(),
        updated_at=utcnow(),
        last_accessed_at=last_accessed_at or utcnow(),
        retention_until=retention_until,
        state="active",
        encrypted_payload=encrypt_bytes(payload),
        metadata_json=json.dumps(metadata, ensure_ascii=False),
    )
    db.session.add(dataset)
    return dataset


def inventory_source_directory(user) -> tuple[int, int, list[str]]:
    root = Path(current_app.config["SOURCE_DIRECTORY"]).resolve()
    root.mkdir(parents=True, exist_ok=True)
    added = changed = 0
    messages = []
    for path in sorted(root.rglob("*.csv")):
        try:
            resolved = path.resolve()
            if root not in resolved.parents or not resolved.is_file():
                continue
            stat = resolved.stat()
            if stat.st_size <= 0 or stat.st_size > current_app.config["MAX_CONTENT_LENGTH"]:
                messages.append(f"{resolved.name}: пропуск по размеру файла.")
                continue
            payload = resolved.read_bytes()
            checksum = hashlib.sha256(payload).hexdigest()
            existing = Dataset.query.filter_by(source_path=str(resolved)).first()
            if existing and existing.state == "deleted":
                messages.append(f"{resolved.name}: ранее удалённый набор пропущен.")
                continue
            modified = datetime.fromtimestamp(stat.st_mtime, timezone.utc).replace(tzinfo=None)
            accessed = datetime.fromtimestamp(stat.st_atime, timezone.utc).replace(tzinfo=None)
            if existing and existing.checksum_sha256 == checksum and existing.encrypted_payload is not None and existing.state != "deleted":
                existing.last_accessed_at = max(existing.last_accessed_at, accessed)
                try:
                    existing_metadata = json.loads(existing.metadata_json or "{}")
                except json.JSONDecodeError:
                    existing_metadata = {}
                existing_metadata["modified_at"] = modified.isoformat()
                existing_metadata["file_owner"] = _file_owner(resolved)
                existing_metadata["accessed_at"] = accessed.isoformat()
                existing.metadata_json = json.dumps(existing_metadata, ensure_ascii=False)
                continue
            if existing:
                previous = preserve_version(existing, user) if existing.encrypted_payload else None
                existing.encrypted_payload = encrypt_bytes(payload)
                existing.checksum_sha256 = checksum
                existing.size_bytes = len(payload)
                existing.updated_at = utcnow()
                existing.last_accessed_at = accessed
                existing.metadata_json = json.dumps({"columns": dataset_fields(payload), "numeric_columns": numeric_columns(payload), "source": "filesystem", "modified_at": modified.isoformat(), "accessed_at": accessed.isoformat(), "file_owner": _file_owner(resolved), "previous_version_id": previous.id if previous else None}, ensure_ascii=False)
                existing.state = "active"
                rule = RetentionRule.query.filter_by(category=existing.category).first()
                existing.retention_until = existing.created_at + timedelta(days=rule.retention_days if rule else 365)
                changed += 1
            else:
                d = ingest_dataset(
                    resolved.name, payload, "experiment", "filesystem", user, str(resolved),
                    {"modified_at": modified.isoformat(), "accessed_at": accessed.isoformat(), "file_owner": _file_owner(resolved)},
                    created_at=datetime.fromtimestamp(getattr(stat, "st_birthtime", stat.st_ctime), timezone.utc).replace(tzinfo=None),
                    last_accessed_at=accessed,
                )
                d.owner_name = user.username
                added += 1
        except (OSError, ValueError) as exc:
            messages.append(f"{path.name}: {exc}")
    db.session.flush()
    return added, changed, messages


def normalized_version_key(name: str) -> str:
    stem = Path(name).stem.casefold()
    stem = re.sub(r"(?:[_ .-]*(?:v|ver(?:sion)?|rev)[_ .-]*\d+(?:\.\d+)*)", " ", stem)
    stem = re.sub(r"(?:[_ .-]*(?:copy|копия)[_ .-]*\d*)", " ", stem)
    stem = re.sub(r"\(\d+\)$", " ", stem)
    return re.sub(r"[^\w]+", " ", stem, flags=re.UNICODE).strip()


def catalog_findings(datasets: list[Dataset], stale_days: int = 365) -> dict:
    active = [d for d in datasets if d.state != "deleted"]
    by_hash: dict[str, list[Dataset]] = {}
    by_name: dict[str, list[Dataset]] = {}
    for d in active:
        by_hash.setdefault(d.checksum_sha256, []).append(d)
        by_name.setdefault(normalized_version_key(d.name), []).append(d)
    duplicate_groups = [group for group in by_hash.values() if len(group) > 1]
    version_groups = [group for group in by_name.values() if len(group) > 1 and len({d.checksum_sha256 for d in group}) > 1]
    duplicate_extra_bytes = sum(sum(d.size_bytes for d in sorted(group, key=lambda x: x.size_bytes)[:-1]) for group in duplicate_groups)
    duplicate_reclaim_ids = set()
    duplicate_candidates = []
    for group in duplicate_groups:
        candidates = sorted(group, key=lambda x: (x.last_accessed_at or x.created_at, x.id))[:-1]
        duplicate_candidates.extend(candidates)
        duplicate_reclaim_ids.update(d.id for d in candidates)
    cutoff = utcnow() - timedelta(days=stale_days)
    dark = [d for d in active if d.last_accessed_at and d.last_accessed_at < cutoff and d.state in {"active", "archived"}]
    total_bytes = sum(d.size_bytes for d in active)
    stale_bytes = sum(d.size_bytes for d in dark)
    protected = {max(group, key=lambda x: (x.last_accessed_at or x.created_at, x.id)).id for group in duplicate_groups}
    reclaim_ids = (duplicate_reclaim_ids | {d.id for d in dark}) - protected
    reclaim_bytes = sum(d.size_bytes for d in active if d.id in reclaim_ids)
    config = StorageSettings.query.first()
    gb = 1024 ** 3
    storage_cost = total_bytes / gb * (config.storage_cost_per_gb_month if config else 0)
    storage_energy = total_bytes / gb * (config.storage_energy_kwh_per_gb_month if config else 0)
    cost_rate = config.storage_cost_per_gb_month if config else 0
    energy_rate = config.storage_energy_kwh_per_gb_month if config else 0
    return {
        "active_count": len(active),
        "total_bytes": total_bytes,
        "duplicate_groups": duplicate_groups,
        "duplicate_candidates": duplicate_candidates,
        "duplicate_count": sum(len(g) - 1 for g in duplicate_groups),
        "duplicate_extra_bytes": duplicate_extra_bytes,
        "version_groups": version_groups,
        "dark_datasets": dark,
        "dark_count": len(dark),
        "dark_bytes": stale_bytes,
        "candidate_reclaim_bytes": reclaim_bytes,
        "candidate_monthly_savings": reclaim_bytes / gb * (config.storage_cost_per_gb_month if config else 0),
        "candidate_energy_savings_kwh": reclaim_bytes / gb * (config.storage_energy_kwh_per_gb_month if config else 0),
        "duplicate_storage_cost_month": duplicate_extra_bytes / gb * cost_rate,
        "duplicate_storage_energy_month_kwh": duplicate_extra_bytes / gb * energy_rate,
        "dark_storage_cost_month": stale_bytes / gb * cost_rate,
        "dark_storage_energy_month_kwh": stale_bytes / gb * energy_rate,
        "storage_cost_month": storage_cost,
        "storage_energy_month_kwh": storage_energy,
        "categories": _category_sizes(active),
        "stale_days": stale_days,
    }


def _category_sizes(datasets):
    totals = {}
    for d in datasets:
        totals[d.category] = totals.get(d.category, 0) + d.size_bytes
    return sorted(totals.items(), key=lambda item: item[1], reverse=True)


def dataset_scope(user):
    query = Dataset.query
    if user.role in {"admin", "steward", "storage_admin", "auditor"}:
        return query
    return query.filter_by(creator_id=user.id)
