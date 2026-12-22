import hashlib
import hmac
import secrets
from functools import wraps

from flask import abort, g, redirect, request, session, url_for

from .extensions import db
from .models import User


ITERATIONS = 600_000
ADMIN_ROLE = "admin"


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)
    return f"pbkdf2_sha256${ITERATIONS}${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, iterations, salt_hex, digest_hex = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        if not 1 <= int(iterations) <= 2_000_000:
            return False
        candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations))
        return hmac.compare_digest(candidate.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def current_user():
    if not hasattr(g, "current_user"):
        user_id = session.get("user_id")
        g.current_user = db.session.get(User, user_id) if user_id else None
        if g.current_user and not g.current_user.is_active:
            session.clear()
            g.current_user = None
    return g.current_user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            return redirect(url_for("main.login", next=request.path))
        if current_user().must_change_password and request.endpoint not in {"main.change_password", "main.logout", "static"}:
            return redirect(url_for("main.change_password"))
        return view(*args, **kwargs)
    return wrapped


def roles_required(*roles):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            user = current_user()
            if user.role != ADMIN_ROLE and user.role not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator
