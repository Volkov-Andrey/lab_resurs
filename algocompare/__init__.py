import os
import secrets
import shutil
import time
from threading import Lock
from datetime import timedelta
from pathlib import Path

from cryptography.fernet import Fernet
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from sqlalchemy import event, inspect, text

from .extensions import db
from .models import AuditLog, Dataset, RetentionRule, StorageSettings, User, utcnow
from .security import current_user, hash_password


def _persistent_secret(path: Path) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        value = path.read_bytes().strip()
        if value:
            return value
    value = secrets.token_bytes(32)
    path.write_bytes(value)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return value


def _fernet_key(instance: Path) -> bytes:
    configured = os.environ.get("APP_ENCRYPTION_KEY", "").strip()
    if configured:
        try:
            Fernet(configured.encode("ascii"))
        except Exception as exc:
            raise RuntimeError("APP_ENCRYPTION_KEY must be a valid Fernet key.") from exc
        return configured.encode("ascii")
    key_path = instance / "data.encryption.key"
    if key_path.exists():
        key = key_path.read_bytes().strip()
        Fernet(key)
        return key
    key = Fernet.generate_key()
    key_path.write_bytes(key)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return key


def create_app(test_config=None, instance_path=None):
    app = Flask(__name__, instance_relative_config=True, instance_path=instance_path)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    instance = Path(app.instance_path)
    db_path = instance / "data.sqlite3"
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("APP_SECRET_KEY") or _persistent_secret(instance / "session.secret").hex(),
        FERNET_KEY=_fernet_key(instance),
        SQLALCHEMY_DATABASE_URI=f"sqlite:///{db_path.as_posix()}",
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        DATABASE_PATH=str(db_path),
        SOURCE_DIRECTORY=os.environ.get("SOURCE_DIRECTORY", "").strip() or str(instance / "source"),
        REDIS_URL=os.environ.get("REDIS_URL"),
        MAX_CONTENT_LENGTH=16 * 1024 * 1024,
        MAX_BENCHMARK_ROWS=250_000,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "0") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    )
    if test_config:
        app.config.update(test_config)

    db.init_app(app)
    from .routes import main
    app.register_blueprint(main)
    retention_lock = Lock()
    last_retention_check = [time.monotonic()]

    @app.before_request
    def prepare_request():
        if time.monotonic() - last_retention_check[0] >= 60:
            with retention_lock:
                if time.monotonic() - last_retention_check[0] >= 60:
                    _apply_expired_retention()
                    last_retention_check[0] = time.monotonic()
        if session.get("user_id"):
            current_user()
        else:
            g.current_user = None
        session.setdefault("csrf_token", secrets.token_urlsafe(32))
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            submitted = request.form.get("_csrf_token", "")
            if not submitted or not secrets.compare_digest(submitted, session.get("csrf_token", "")):
                abort(400, description="Срок действия формы истёк. Обновите страницу и повторите действие.")

    @app.context_processor
    def inject_template_values():
        return {
            "current_user": current_user,
            "csrf_token": lambda: session.get("csrf_token", ""),
            "role_labels": {
                "admin": "Администратор",
                "owner": "Владелец данных",
                "steward": "Дата-стюард",
                "storage_admin": "Администратор хранилища",
                "auditor": "Аудитор",
            },
            "category_labels": {
                "experiment": "Экспериментальные",
                "reference": "Справочные",
                "temporary": "Временные",
                "other": "Прочие",
            },
            "source_labels": {
                "demo": "демо",
                "upload": "загрузка",
                "filesystem": "файловая система",
            },
        }

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(413)
    def handle_client_error(error):
        code = getattr(error, "code", 400)
        messages = {
            400: "Запрос не удалось обработать.",
            403: "У вашей роли нет доступа к этому действию.",
            404: "Запрошенная страница или объект не найдены.",
            413: "Файл слишком большой. Ограничение для загрузки — 16 МБ.",
        }
        description = getattr(error, "description", None) or messages.get(code, "Запрос не удалось обработать.")
        return render_template("error.html", code=code, message=description), code

    @app.errorhandler(500)
    def handle_server_error(error):
        db.session.rollback()
        app.logger.exception("Необработанная ошибка приложения", exc_info=error)
        return render_template("error.html", code=500, message="Система не смогла выполнить действие. Проверьте ввод и повторите попытку."), 500

    with app.app_context():
        engine = db.engine
        if engine.dialect.name == "sqlite":
            @event.listens_for(engine, "connect")
            def configure_sqlite(connection, connection_record):
                cursor = connection.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute("PRAGMA secure_delete=ON")
                cursor.execute("PRAGMA busy_timeout=5000")
                cursor.close()
        db.create_all()
        if "kind" not in {column["name"] for column in inspect(engine).get_columns("deletion_requests")}:
            with engine.begin() as connection:
                connection.execute(text("ALTER TABLE deletion_requests ADD COLUMN kind VARCHAR(16) NOT NULL DEFAULT 'delete'"))
        _seed_database(app)
        _apply_expired_retention()
    return app


def _seed_database(app):
    if User.query.count() == 0:
        username = (os.environ.get("ADMIN_USERNAME", "").strip() or "admin")[:80]
        password = os.environ.get("ADMIN_PASSWORD", "").strip() or "ChangeMe123!"
        admin = User(username=username, full_name="Администратор демонстрационной системы", password_hash=hash_password(password), role="admin", must_change_password=True)
        db.session.add(admin)
        db.session.flush()
        db.session.add(AuditLog(actor_id=admin.id, actor_name=admin.username, action="initial_account_created", entity_type="user", entity_id=str(admin.id), details="Создана первичная административная учётная запись."))
    defaults = [
        ("experiment", 365, True),
        ("reference", 3650, True),
        ("temporary", 90, True),
        ("other", 365, True),
    ]
    for category, days, archive in defaults:
        if not RetentionRule.query.filter_by(category=category).first():
            db.session.add(RetentionRule(category=category, retention_days=days, archive_on_expiry=archive))
    settings = StorageSettings.query.first()
    if settings is None:
        settings = StorageSettings(id=1)
        db.session.add(settings)
    else:
        # Seed the author details supplied for this coursework into an existing
        # demo database, while preserving any value already edited by its admin.
        if not settings.author_name:
            settings.author_name = "Волков А. М."
        if not settings.author_group:
            settings.author_group = "ИД23-2"
        if settings.author_school in ("", "Финансовый университет"):
            settings.author_school = "Финансовый университет при Правительстве Российской Федерации"
        if not settings.author_contact:
            settings.author_contact = "233486@edu.fa.ru"
        if not settings.author_experience:
            settings.author_experience = "В проекте использованы Python, Flask, SQLAlchemy, SQLite, CSV, HTML, CSS, JavaScript, Git и средства криптографической защиты данных."
        if not settings.project_start_date:
            settings.project_start_date = "16.12.2026"
        if not settings.project_end_date:
            settings.project_end_date = "17.12.2026"
    db.session.commit()
    if Dataset.query.count() == 0:
        _seed_sample_datasets(app)


def _apply_expired_retention():
    now = utcnow()
    due = Dataset.query.filter(Dataset.state == "active", Dataset.retention_until.is_not(None), Dataset.retention_until <= now).all()
    changed = 0
    for dataset in due:
        rule = RetentionRule.query.filter_by(category=dataset.category).first()
        if rule and rule.archive_on_expiry:
            dataset.state = "archived"
            dataset.updated_at = now
            db.session.add(AuditLog(actor_name="system", action="dataset_archived", entity_type="dataset", entity_id=str(dataset.id), details="Автоматическое архивирование при наступлении срока хранения."))
            changed += 1
    if changed:
        db.session.commit()


def _seed_sample_datasets(app):
    from datetime import timedelta
    from .services.catalog import ingest_dataset
    from .models import User
    import csv
    import io
    import math
    import random

    admin = User.query.order_by(User.id).first()
    sample_path = Path(app.root_path).parent / "data" / "samples" / "lab_readings.csv"
    if sample_path.exists():
        payload = sample_path.read_bytes()
    else:
        rng = random.Random(2026)
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["sample_id", "elapsed_seconds", "temperature_c", "signal_mv", "concentration_mg_l"])
        for i in range(1200):
            writer.writerow([f"S-{i + 1:05d}", round(i * 0.25, 2), round(21.5 + math.sin(i / 90) + rng.gauss(0, .08), 4), round(110 + math.sin(i / 13) * 5 + rng.gauss(0, 1.4), 4), round(max(0, 2.4 + math.cos(i / 55) * .3 + rng.gauss(0, .04)), 4)])
        payload = output.getvalue().encode("utf-8")
    source_directory = Path(app.config["SOURCE_DIRECTORY"])
    source_directory.mkdir(parents=True, exist_ok=True)
    if not os.environ.get("SOURCE_DIRECTORY") and sample_path.exists():
        source_sample = source_directory / "lab_readings.csv"
        if not source_sample.exists():
            shutil.copy2(sample_path, source_sample)
    d1 = ingest_dataset("lab_readings.csv", payload, "experiment", "demo", admin, extra={"synthetic": True, "description": "Моделированный ряд лабораторных измерений; реальные данные центра не включены."})
    d1.owner_name = "Демонстрационные данные"
    d2 = ingest_dataset("lab_readings_copy.csv", payload, "temporary", "demo", admin, extra={"synthetic": True, "description": "Копия демонстрационного файла для показа поиска дубликатов."}, created_at=utcnow() - timedelta(days=420), last_accessed_at=utcnow() - timedelta(days=420))
    d2.owner_name = "Демонстрационные данные"
    v1 = b"sample_id,temperature_c\nA-01,21.10\nA-02,21.45\nA-03,21.38\nA-04,21.92\n"
    v2 = b"sample_id,temperature_c\nA-01,21.12\nA-02,21.44\nA-03,21.40\nA-04,21.90\nA-05,22.01\n"
    d3 = ingest_dataset("temperature_series_v1.csv", v1, "reference", "demo", admin, extra={"synthetic": True, "description": "Первая версия короткого демонстрационного ряда."})
    d4 = ingest_dataset("temperature_series_v2.csv", v2, "reference", "demo", admin, extra={"synthetic": True, "description": "Вторая версия демонстрационного ряда."})
    d3.owner_name = d4.owner_name = "Демонстрационные данные"
    db.session.commit()
