from cryptography.fernet import Fernet, InvalidToken
from flask import current_app


def get_fernet():
    return Fernet(current_app.config["FERNET_KEY"])


def encrypt_bytes(value: bytes) -> bytes:
    return get_fernet().encrypt(value)


def decrypt_bytes(value: bytes) -> bytes:
    try:
        return get_fernet().decrypt(value)
    except InvalidToken as exc:
        raise ValueError("Не удалось расшифровать содержимое. Проверьте ключ шифрования приложения.") from exc
