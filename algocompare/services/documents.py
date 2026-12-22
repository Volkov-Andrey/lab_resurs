import dbm.dumb
import json
import re
from pathlib import Path
from threading import RLock

from flask import current_app

from .crypto import decrypt_bytes, encrypt_bytes


class DocumentStore:
    """Encrypted, persistent key-value documents. Redis is an optional cache."""

    def __init__(self):
        self.directory = Path(current_app.instance_path) / "documents"
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path = str(self.directory / "store")
        self.lock = RLock()
        self.client = None
        if current_app.config.get("REDIS_URL"):
            try:
                import redis
                client = redis.Redis.from_url(current_app.config["REDIS_URL"], decode_responses=True,
                                              socket_connect_timeout=1, socket_timeout=1)
                client.ping()
                self.client = client
            except Exception:
                current_app.logger.warning("Redis недоступен; используется локальное хранилище документов.")

    @staticmethod
    def _key(key):
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", str(key)):
            raise ValueError("Недопустимый ключ документа.")
        return str(key)

    @staticmethod
    def _encode(document):
        raw = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return encrypt_bytes(raw)

    @staticmethod
    def _decode(raw):
        return json.loads(decrypt_bytes(raw).decode("utf-8"))

    def put(self, key: str, document: dict):
        key = self._key(key)
        value = self._encode(document)
        with self.lock, dbm.dumb.open(self.path, "c") as store:
            store[key.encode("ascii")] = value
        if self.client:
            try:
                self.client.set(f"benchmark:{key}", value.decode("ascii"))
            except Exception:
                current_app.logger.warning("Не удалось обновить кеш Redis.")
        return "encrypted-key-value"

    def get(self, key: str):
        key = self._key(key)
        with self.lock, dbm.dumb.open(self.path, "c") as store:
            value = store.get(key.encode("ascii"))
        if value is not None:
            return self._decode(value)
        # Read documents created by the earlier file-based implementation.
        legacy = self.directory / f"{key}.json"
        if legacy.is_file():
            envelope = json.loads(legacy.read_text(encoding="utf-8"))
            document = self._decode(envelope["ciphertext"].encode("ascii"))
            self.put(key, document)
            return document
        if self.client:
            try:
                cached = self.client.get(f"benchmark:{key}")
                if cached:
                    document = self._decode(cached.encode("ascii"))
                    self.put(key, document)
                    return document
            except Exception:
                current_app.logger.warning("Не удалось прочитать кеш Redis.")
        return None

    def snapshot(self):
        for path in self.directory.glob("*.json"):
            if re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", path.stem):
                self.get(path.stem)
        with self.lock, dbm.dumb.open(self.path, "c") as store:
            return {key.decode("ascii"): self._decode(store[key]) for key in store.keys()}

    def replace_snapshot(self, documents):
        validated = {self._key(key): self._encode(value) for key, value in documents.items()}
        with self.lock, dbm.dumb.open(self.path, "c") as store:
            for key in list(store.keys()):
                del store[key]
            for key, value in validated.items():
                store[key.encode("ascii")] = value
        # Remove legacy files so that a restored deletion cannot be resurrected.
        for path in self.directory.glob("*.json"):
            if re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", path.stem):
                path.unlink()
        if self.client:
            try:
                keys = list(self.client.scan_iter(match="benchmark:*"))
                if keys:
                    self.client.delete(*keys)
                for key, value in validated.items():
                    self.client.set(f"benchmark:{key}", value.decode("ascii"))
            except Exception:
                current_app.logger.warning("Не удалось обновить кеш Redis после восстановления.")


def document_store():
    store = current_app.extensions.get("document_store")
    if store is None:
        store = current_app.extensions["document_store"] = DocumentStore()
    return store
