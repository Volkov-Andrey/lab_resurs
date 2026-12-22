import base64
import gzip
import hashlib
import json
import os
import shutil
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from flask import current_app
from sqlalchemy import DateTime, create_engine, event, inspect
from sqlalchemy.orm import sessionmaker

from ..extensions import db
from ..models import AuditLog, BenchmarkBatch, BenchmarkResult, Dataset, DeletionRequest, RetentionRule, StorageSettings, User
from .crypto import decrypt_bytes, encrypt_bytes
from .documents import document_store

MODELS = (User, Dataset, BenchmarkBatch, BenchmarkResult, AuditLog, RetentionRule, DeletionRequest, StorageSettings)
FORMAT_VERSION = 1


def _backup_directory() -> Path:
    folder = Path(current_app.instance_path) / "backups"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def _manifest_path() -> Path:
    return _backup_directory() / "manifest.json"


def _load_manifest() -> list[dict]:
    path = _manifest_path()
    if not path.exists():
        return []
    try:
        records = json.loads(path.read_text(encoding="utf-8"))
        return records if isinstance(records, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _save_manifest(records: list[dict]):
    path = _manifest_path()
    temp = path.with_suffix(".json.tmp")
    temp.write_text(json.dumps(records, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp, path)


def _encode_value(value):
    if isinstance(value, bytes):
        return {"__binary__": base64.b64encode(value).decode("ascii")}
    if isinstance(value, datetime):
        return {"__datetime__": value.isoformat()}
    return value


def _decode_value(value, column):
    if isinstance(value, dict) and "__binary__" in value:
        return base64.b64decode(value["__binary__"])
    if isinstance(value, dict) and "__datetime__" in value:
        return datetime.fromisoformat(value["__datetime__"])
    if isinstance(column.type, DateTime) and isinstance(value, str):
        return datetime.fromisoformat(value)
    return value


def _current_state() -> dict[str, dict[str, dict]]:
    state = {}
    for model in MODELS:
        mapper = inspect(model)
        key_column = mapper.primary_key[0]
        table = {}
        for row in db.session.execute(db.select(model)).scalars():
            record = {column.key: _encode_value(getattr(row, column.key)) for column in mapper.columns}
            table[str(getattr(row, key_column.key))] = record
        state[model.__tablename__] = table
    state["document_store"] = {key: {"document": value} for key, value in document_store().snapshot().items()}
    return state


def _apply_package(state: dict, package: dict):
    for table, rows in package.get("changes", {}).items():
        state.setdefault(table, {}).update(rows)
    for table, keys in package.get("deletes", {}).items():
        for key in keys:
            state.setdefault(table, {}).pop(str(key), None)


def _read_package(record: dict) -> dict:
    path = _backup_directory() / record["filename"]
    if not path.is_file():
        raise ValueError(f"Файл резервной копии {record['filename']} не найден.")
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != record["checksum"]:
        raise ValueError(f"Контрольная сумма резервной копии {record['filename']} не совпадает.")
    try:
        package = json.loads(gzip.decompress(decrypt_bytes(raw)).decode("utf-8"))
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        raise ValueError("Не удалось расшифровать или прочитать резервную копию.") from exc
    if package.get("format_version") != FORMAT_VERSION:
        raise ValueError("Версия формата резервной копии не поддерживается.")
    return package


def _chain_for(target_id: str, records: list[dict]) -> list[dict]:
    by_id = {r["id"]: r for r in records}
    if target_id not in by_id:
        raise ValueError("Резервная копия не найдена в каталоге.")
    chain, seen = [], set()
    current = by_id[target_id]
    while current:
        if current["id"] in seen:
            raise ValueError("В цепочке резервных копий обнаружен цикл.")
        seen.add(current["id"])
        chain.append(current)
        parent_id = current.get("parent_id")
        current = by_id.get(parent_id) if parent_id else None
        if parent_id and current is None:
            raise ValueError("Для инкрементальной копии отсутствует родительская резервная копия.")
    chain.reverse()
    if not chain or chain[0].get("kind") != "full":
        raise ValueError("Цепочка должна начинаться с полной резервной копии.")
    return chain


def verify_backup(target_id: str) -> dict:
    records = _load_manifest()
    chain = _chain_for(target_id, records)
    prior_checksum = None
    for index, record in enumerate(chain):
        package = _read_package(record)
        if package.get("kind") != record.get("kind"):
            raise ValueError("Тип резервной копии в файле и каталоге не совпадает.")
        if index == 0:
            if package.get("kind") != "full":
                raise ValueError("Первая копия в цепочке не является полной.")
        elif package.get("parent_checksum") != prior_checksum:
            raise ValueError("Нарушена связь контрольных сумм между копиями.")
        prior_checksum = record["checksum"]
    return {"valid": True, "chain_length": len(chain), "latest": chain[-1], "message": "Целостность всех файлов в цепочке подтверждена."}


def create_backup(kind: str, actor: str) -> dict:
    if kind not in {"full", "incremental"}:
        raise ValueError("Допустимы полная или инкрементальная копия.")
    records = _load_manifest()
    if kind == "incremental" and not records:
        kind = "full"
    parent = records[-1] if records and kind == "incremental" else None
    current = _current_state()
    backup_id = uuid.uuid4().hex
    now = datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds")
    if parent:
        previous = _reconstruct_state(parent["id"], records)
        changes, deletes = {}, {}
        for table, rows in current.items():
            old = previous.get(table, {})
            changed_rows = {key: value for key, value in rows.items() if old.get(key) != value}
            removed_rows = sorted(set(old) - set(rows))
            if changed_rows:
                changes[table] = changed_rows
            if removed_rows:
                deletes[table] = removed_rows
        base_checksum = parent.get("base_checksum") or parent["checksum"]
        parent_checksum = parent["checksum"]
    else:
        changes, deletes = current, {}
        base_checksum = None
        parent_checksum = None
    package = {
        "format_version": FORMAT_VERSION,
        "id": backup_id,
        "kind": kind,
        "created_at": now,
        "actor": actor,
        "parent_checksum": parent_checksum,
        "base_checksum": base_checksum or "",
        "changes": changes,
        "deletes": deletes,
    }
    compressed = gzip.compress(json.dumps(package, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), compresslevel=6)
    encrypted = encrypt_bytes(compressed)
    checksum = hashlib.sha256(encrypted).hexdigest()
    filename = f"{now.replace(':', '').replace('-', '')}_{kind}_{backup_id[:8]}.ecobak"
    path = _backup_directory() / filename
    path.write_bytes(encrypted)
    record = {
        "id": backup_id,
        "filename": filename,
        "checksum": checksum,
        "kind": kind,
        "created_at": now,
        "actor": actor,
        "parent_id": parent["id"] if parent else None,
        "parent_checksum": parent_checksum,
        "base_checksum": base_checksum,
        "size_bytes": len(encrypted),
    }
    records.append(record)
    _save_manifest(records)
    return record


def _reconstruct_state(target_id: str, records: list[dict] | None = None) -> dict:
    records = records if records is not None else _load_manifest()
    state: dict[str, dict[str, dict]] = {}
    chain = _chain_for(target_id, records)
    prior_checksum = None
    for index, record in enumerate(chain):
        package = _read_package(record)
        if index and package.get("parent_checksum") != prior_checksum:
            raise ValueError("Контрольная сумма родительской копии не совпадает.")
        if record["kind"] == "full":
            state = {}
        _apply_package(state, package)
        prior_checksum = record["checksum"]
    return state


def restore_backup(target_id: str) -> dict:
    records = _load_manifest()
    verification = verify_backup(target_id)
    state = _reconstruct_state(target_id, records)
    if not any(state.get("users", {}).values()):
        raise ValueError("Восстановление отменено: в копии не найдено ни одной учётной записи.")
    database_path = Path(current_app.config["DATABASE_PATH"])
    database_path.parent.mkdir(parents=True, exist_ok=True)
    staging_path = database_path.with_name("restore_staging.sqlite3")
    next_path = database_path.with_name("restore_next.sqlite3")
    for path in (staging_path, next_path):
        if path.exists():
            path.unlink()
    stage_engine = create_engine(f"sqlite:///{staging_path.as_posix()}")
    @event.listens_for(stage_engine, "connect")
    def configure_staging_sqlite(connection, connection_record):
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA secure_delete=ON")
        cursor.close()
    try:
        db.metadata.create_all(stage_engine)
        StageSession = sessionmaker(bind=stage_engine)
        stage_session = StageSession()
        model_by_table = {model.__tablename__: model for model in MODELS}
        for table, rows in state.items():
            model = model_by_table.get(table)
            if model is None:
                continue
            columns = {column.key: column for column in inspect(model).columns}
            for record in rows.values():
                clean = {name: _decode_value(value, columns[name]) for name, value in record.items() if name in columns}
                stage_session.add(model(**clean))
        stage_session.commit()
        stage_session.close()
        with closing(sqlite3.connect(staging_path)) as connection:
            integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
            foreign_errors = connection.execute("PRAGMA foreign_key_check").fetchall()
        if integrity != "ok" or foreign_errors:
            raise ValueError("Проверка восстановленной базы данных выявила ошибки целостности.")
        documents = {key: row["document"] for key, row in state.get("document_store", {}).items()}
        previous_documents = document_store().snapshot()
        db.session.remove()
        db.engine.dispose()
        shutil.copy2(staging_path, next_path)
        previous_path = None
        if database_path.exists():
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
            previous_path = database_path.with_name(f"{database_path.stem}.pre_restore_{stamp}{database_path.suffix}")
            os.replace(database_path, previous_path)
        try:
            os.replace(next_path, database_path)
            document_store().replace_snapshot(documents)
        except Exception:
            if previous_path and previous_path.exists():
                os.replace(previous_path, database_path)
            document_store().replace_snapshot(previous_documents)
            raise
        return {"valid": True, "chain_length": verification["chain_length"], "message": "База восстановлена, проверка SQLite и внешних ключей пройдена."}
    finally:
        stage_engine.dispose()
        if staging_path.exists():
            staging_path.unlink()


def list_backups() -> list[dict]:
    records = _load_manifest()
    for record in records:
        path = _backup_directory() / record.get("filename", "")
        record["exists"] = path.is_file()
        if path.is_file():
            record["actual_checksum"] = hashlib.sha256(path.read_bytes()).hexdigest()
            record["checksum_ok"] = record["actual_checksum"] == record.get("checksum")
        else:
            record["checksum_ok"] = False
    return list(reversed(records))
