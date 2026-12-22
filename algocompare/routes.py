import csv
import io
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Blueprint, abort, current_app, flash, g, make_response, redirect, render_template, request, send_file, session, url_for
from sqlalchemy import or_

from .extensions import db
from .models import AuditLog, BenchmarkBatch, BenchmarkResult, Dataset, DeletionRequest, RetentionRule, StorageSettings, User, utcnow
from .security import current_user, hash_password, login_required, roles_required, verify_password
from .services.backups import create_backup, list_backups, restore_backup, verify_backup
from .services.benchmarks import OPERATIONS, run_comparison
from .services.catalog import catalog_findings, dataset_fields, dataset_scope, ingest_dataset, inspect_quality, inventory_source_directory, numeric_columns, preserve_version
from .services.crypto import decrypt_bytes, encrypt_bytes

main = Blueprint("main", __name__)

ROLE_LABELS = {
    "admin": "Администратор",
    "owner": "Владелец данных",
    "steward": "Дата-стюард",
    "storage_admin": "Администратор хранилища",
    "auditor": "Аудитор",
}
EDIT_ROLES = {"owner", "steward", "admin"}
STORAGE_ROLES = {"storage_admin", "admin"}


def _audit(action, entity_type, entity_id=None, details="", actor=None):
    actor = actor or current_user()
    db.session.add(AuditLog(
        actor_id=actor.id if actor else None,
        actor_name=actor.username if actor else "system",
        action=action,
        entity_type=entity_type,
        entity_id=str(entity_id) if entity_id is not None else None,
        details=str(details)[:2000],
        created_at=utcnow(),
    ))


def _visible_dataset(dataset_id):
    dataset = dataset_scope(current_user()).filter_by(id=dataset_id).first()
    if not dataset:
        abort(404)
    return dataset


def _can_edit(dataset):
    user = current_user()
    return user.role in {"admin", "steward"} or (user.role == "owner" and dataset.creator_id == user.id)


def _parse_metadata(dataset):
    try:
        value = json.loads(dataset.metadata_json or "{}")
        return value if isinstance(value, dict) else {}
    except (TypeError, json.JSONDecodeError):
        return {}


def _bytes(value):
    value = max(0, int(value or 0))
    units = ("Б", "КБ", "МБ", "ГБ", "ТБ")
    amount = float(value)
    for unit in units:
        if amount < 1024 or unit == units[-1]:
            return f"{amount:.1f} {unit}" if unit != "Б" else f"{int(amount)} Б"
        amount /= 1024


def _format_datetime(value):
    if not value:
        return "—"
    aware = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value
    return aware.astimezone().strftime("%d.%m.%Y %H:%M")


def _csv_safe(value):
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def _ensure_dataset_access(batch):
    if not batch or not dataset_scope(current_user()).filter_by(id=batch.dataset_id).first():
        abort(404)
    return batch


@main.app_context_processor
def template_helpers():
    return {"format_bytes": _bytes, "format_datetime": _format_datetime}


@main.app_template_filter("fromjson")
def from_json_filter(value):
    try:
        return json.loads(value or "{}")
    except (TypeError, json.JSONDecodeError):
        return {}


@main.route("/")
def index():
    return redirect(url_for("main.dashboard" if current_user() else "main.login"))


@main.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("main.dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = User.query.filter_by(username=username).first()
        if not user or not user.is_active or not verify_password(password, user.password_hash):
            flash("Не удалось войти. Проверьте логин и пароль.", "error")
            return render_template("login.html", username=username), 401
        session.clear()
        session["user_id"] = user.id
        session["csrf_token"] = __import__("secrets").token_urlsafe(32)
        session.permanent = True
        _audit("login", "user", user.id, "Успешная авторизация.", user)
        db.session.commit()
        next_path = request.args.get("next") or request.form.get("next", "")
        if not next_path.startswith("/") or next_path.startswith("//"):
            next_path = url_for("main.dashboard")
        if user.must_change_password:
            return redirect(url_for("main.change_password"))
        return redirect(next_path)
    return render_template("login.html", username="")


@main.route("/register", methods=["GET", "POST"])
def register():
    if current_user():
        return redirect(url_for("main.dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        full_name = request.form.get("full_name", "").strip()
        password = request.form.get("password", "")
        repeated = request.form.get("password_repeat", "")
        errors = []
        if not re.fullmatch(r"[A-Za-zА-Яа-яЁё0-9._-]{3,80}", username):
            errors.append("Логин должен содержать от 3 до 80 букв, цифр, точки, дефиса или подчёркивания.")
        if User.query.filter_by(username=username).first():
            errors.append("Такой логин уже зарегистрирован.")
        if not full_name:
            errors.append("Укажите имя пользователя.")
        if len(password) < 12:
            errors.append("Пароль должен содержать не менее 12 символов.")
        if password != repeated:
            errors.append("Пароли не совпадают.")
        if errors:
            for error in errors:
                flash(error, "error")
            return render_template("register.html", username=username, full_name=full_name), 400
        user = User(username=username, full_name=full_name, password_hash=hash_password(password), role="owner", must_change_password=False)
        db.session.add(user)
        db.session.flush()
        _audit("registered", "user", user.id, "Создана учётная запись владельца данных.", user)
        db.session.commit()
        flash("Учётная запись создана. Теперь войдите в систему.", "success")
        return redirect(url_for("main.login"))
    return render_template("register.html", username="", full_name="")


@main.route("/change-password", methods=["GET", "POST"])
@login_required
def change_password():
    user = current_user()
    if request.method == "POST":
        old = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        repeated = request.form.get("password_repeat", "")
        if not verify_password(old, user.password_hash):
            flash("Текущий пароль введён неверно.", "error")
        elif len(new) < 12:
            flash("Новый пароль должен содержать не менее 12 символов.", "error")
        elif new != repeated:
            flash("Новые пароли не совпадают.", "error")
        elif verify_password(new, user.password_hash):
            flash("Выберите новый пароль, который отличается от текущего.", "error")
        else:
            user.password_hash = hash_password(new)
            user.must_change_password = False
            user.updated_at = utcnow()
            _audit("password_changed", "user", user.id, "Обновлён пароль пользователя.")
            db.session.commit()
            flash("Пароль обновлён.", "success")
            return redirect(url_for("main.dashboard"))
    return render_template("change_password.html")


@main.route("/logout", methods=["POST"])
@login_required
def logout():
    user = current_user()
    _audit("logout", "user", user.id, "Пользователь завершил сеанс.")
    db.session.commit()
    session.clear()
    flash("Вы вышли из системы.", "info")
    return redirect(url_for("main.login"))


@main.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    datasets = dataset_scope(user).order_by(Dataset.created_at.desc()).all()
    active = [d for d in datasets if d.state != "deleted"]
    stale_days = max(1, min(request.args.get("stale_days", 365, type=int), 3650))
    findings = catalog_findings(datasets, stale_days)
    batches_query = BenchmarkBatch.query.join(Dataset).filter(Dataset.id.in_([d.id for d in datasets])) if datasets else BenchmarkBatch.query.filter(False)
    recent_batches = batches_query.order_by(BenchmarkBatch.created_at.desc()).limit(6).all()
    latest_batch = recent_batches[0] if recent_batches else None
    trend_operation = request.args.get("trend_operation", "sort")
    if trend_operation not in OPERATIONS:
        trend_operation = "sort"
    trend_batches = batches_query.filter(BenchmarkBatch.operation == trend_operation).order_by(BenchmarkBatch.created_at.desc()).limit(6).all()
    trend_rows = []
    for batch in reversed(trend_batches):
        for result in batch.results:
            count = max(1, batch.input_size)
            trend_rows.append({
                "date": _format_datetime(batch.created_at),
                "algorithm": result.display_name,
                "input_size": batch.input_size,
                "time_per_1000": result.elapsed_ms * 1000 / count,
                "memory_per_1000": result.peak_memory_bytes * 1000 / count,
                "energy_per_1000": result.energy_joules * 1000 / count,
            })
    trend_maxima = {key: max((row[key] for row in trend_rows), default=1) or 1 for key in ("time_per_1000", "memory_per_1000", "energy_per_1000")}
    open_requests = DeletionRequest.query.filter_by(status="pending")
    if user.role not in {"admin", "storage_admin", "steward"}:
        open_requests = open_requests.filter(DeletionRequest.requested_by_id == user.id)
    return render_template(
        "dashboard.html",
        findings=findings,
        active_datasets=active,
        recent_batches=recent_batches,
        latest_batch=latest_batch,
        trend_rows=trend_rows,
        trend_maxima=trend_maxima,
        trend_operation=trend_operation,
        operations=OPERATIONS,
        user_count=User.query.count(),
        open_request_count=open_requests.count(),
        stale_days=stale_days,
    )


@main.route("/datasets", methods=["GET", "POST"])
@login_required
def datasets():
    user = current_user()
    rules = RetentionRule.query.order_by(RetentionRule.category).all()
    if request.method == "POST":
        if user.role not in EDIT_ROLES:
            abort(403)
        uploaded = request.files.get("dataset_file")
        if not uploaded or not uploaded.filename:
            flash("Выберите CSV-файл для загрузки.", "error")
        else:
            try:
                payload = uploaded.stream.read(current_app.config["MAX_CONTENT_LENGTH"] + 1)
                category = request.form.get("category", "experiment")
                if category not in {r.category for r in rules}:
                    raise ValueError("Выберите категорию из списка.")
                dataset = ingest_dataset(uploaded.filename, payload, category, "upload", user)
                db.session.flush()
                _audit("dataset_uploaded", "dataset", dataset.id, f"Загружен CSV, размер {dataset.size_bytes} байт, SHA-256 {dataset.checksum_sha256}.")
                db.session.commit()
                flash("Набор данных добавлен и зашифрован в хранилище приложения.", "success")
                return redirect(url_for("main.dataset_detail", dataset_id=dataset.id))
            except ValueError as exc:
                db.session.rollback()
                flash(str(exc), "error")
    query = dataset_scope(user)
    search = request.args.get("q", "").strip()[:120]
    category = request.args.get("category", "").strip()
    state = request.args.get("state", "").strip()
    media_type = request.args.get("media_type", "").strip()[:120]
    try:
        min_bytes = max(0, int(request.args.get("min_bytes", "0") or 0))
        max_bytes = max(0, int(request.args.get("max_bytes", "0") or 0))
        if min_bytes:
            query = query.filter(Dataset.size_bytes >= min_bytes)
        if max_bytes:
            query = query.filter(Dataset.size_bytes <= max_bytes)
    except ValueError:
        min_bytes = max_bytes = 0
        flash("Размер файла должен быть задан числом байтов.", "warning")
    accessed_after = request.args.get("accessed_after", "").strip()
    accessed_before = request.args.get("accessed_before", "").strip()
    for raw, comparator in ((accessed_after, "after"), (accessed_before, "before")):
        if raw:
            try:
                parsed = datetime.strptime(raw, "%Y-%m-%d")
                local_zone = datetime.now().astimezone().tzinfo
                parsed = parsed.replace(tzinfo=local_zone).astimezone(timezone.utc).replace(tzinfo=None)
                next_day = (datetime.strptime(raw, "%Y-%m-%d") + timedelta(days=1)).replace(tzinfo=local_zone).astimezone(timezone.utc).replace(tzinfo=None)
                query = query.filter(Dataset.last_accessed_at >= parsed if comparator == "after" else Dataset.last_accessed_at < next_day)
            except ValueError:
                flash("Дата последнего обращения должна быть в формате ГГГГ-ММ-ДД.", "warning")
    if search:
        query = query.filter(or_(Dataset.name.ilike(f"%{search}%"), Dataset.category.ilike(f"%{search}%"), Dataset.owner_name.ilike(f"%{search}%"), Dataset.source_type.ilike(f"%{search}%")))
    if category:
        query = query.filter_by(category=category)
    if state:
        query = query.filter_by(state=state)
    if media_type:
        query = query.filter(Dataset.media_type.ilike(f"%{media_type}%"))
    sort = request.args.get("sort", "created")
    sort_columns = {"name": Dataset.name, "size": Dataset.size_bytes, "created": Dataset.created_at, "accessed": Dataset.last_accessed_at}
    sort_column = sort_columns.get(sort, Dataset.created_at)
    rows = query.order_by(sort_column.asc() if request.args.get("direction") == "asc" else sort_column.desc()).all()
    findings = catalog_findings(rows)
    return render_template("datasets/list.html", datasets=rows, rules=rules, findings=findings, q=search, selected_category=category, selected_state=state, media_type=media_type, min_bytes=min_bytes, max_bytes=max_bytes, accessed_after=accessed_after, accessed_before=accessed_before, sort=sort)


@main.route("/datasets/inventory", methods=["POST"])
@roles_required("steward")
def inventory():
    try:
        added, changed, messages = inventory_source_directory(current_user())
        _audit("source_inventory", "source", current_app.config["SOURCE_DIRECTORY"], f"Добавлено {added}, обновлено {changed}.")
        db.session.commit()
        flash(f"Инвентаризация завершена: новых наборов {added}, обновлено {changed}.", "success")
        for message in messages[:5]:
            flash(message, "warning")
    except OSError as exc:
        db.session.rollback()
        flash(f"Не удалось прочитать папку источника: {exc}", "error")
    return redirect(url_for("main.datasets"))


@main.route("/datasets/<int:dataset_id>")
@login_required
def dataset_detail(dataset_id):
    dataset = _visible_dataset(dataset_id)
    metadata = _parse_metadata(dataset)
    rules = RetentionRule.query.order_by(RetentionRule.category).all()
    duplicates = dataset_scope(current_user()).filter(Dataset.checksum_sha256 == dataset.checksum_sha256, Dataset.id != dataset.id, Dataset.state != "deleted").all()
    return render_template("datasets/detail.html", dataset=dataset, metadata=metadata, numeric_columns=metadata.get("numeric_columns", []), can_edit=_can_edit(dataset), rules=rules, duplicates=duplicates)


@main.route("/datasets/<int:dataset_id>/quality", methods=["POST"])
@login_required
def dataset_quality(dataset_id):
    dataset = _visible_dataset(dataset_id)
    if not _can_edit(dataset):
        abort(403)
    try:
        report = inspect_quality(dataset)
        metadata = _parse_metadata(dataset)
        metadata["quality_report"] = report
        dataset.metadata_json = json.dumps(metadata, ensure_ascii=False)
        _audit("dataset_quality_checked", "dataset", dataset.id, json.dumps(report, ensure_ascii=False))
        db.session.commit()
        flash("Проверка качества завершена.", "success" if report["passed"] else "warning")
    except (ValueError, UnicodeDecodeError, csv.Error) as exc:
        db.session.rollback()
        flash(str(exc), "error")
    return redirect(url_for("main.dataset_detail", dataset_id=dataset.id))


@main.route("/datasets/<int:dataset_id>/confirm-duplicate", methods=["POST"])
@login_required
def confirm_duplicate(dataset_id):
    dataset = _visible_dataset(dataset_id)
    if not _can_edit(dataset):
        abort(403)
    other = _visible_dataset(request.form.get("duplicate_of", 0, type=int))
    if other.id == dataset.id or other.state == "deleted" or other.checksum_sha256 != dataset.checksum_sha256:
        abort(400)
    metadata = _parse_metadata(dataset)
    metadata["duplicate_of"] = other.id
    dataset.metadata_json = json.dumps(metadata, ensure_ascii=False)
    _audit("duplicate_confirmed", "dataset", dataset.id, f"Подтверждён дубликат набора {other.id}.")
    db.session.commit()
    flash("Связь с исходным набором сохранена.", "success")
    return redirect(url_for("main.dataset_detail", dataset_id=dataset.id))


@main.route("/datasets/<int:dataset_id>/edit", methods=["POST"])
@login_required
def dataset_edit(dataset_id):
    dataset = _visible_dataset(dataset_id)
    if not _can_edit(dataset) or dataset.state == "deleted":
        abort(403)
    name = request.form.get("name", "").strip()
    category = request.form.get("category", "").strip()
    rule = RetentionRule.query.filter_by(category=category).first()
    if not name or len(name) > 240 or not rule:
        flash("Введите имя до 240 символов и выберите существующую категорию.", "error")
        return redirect(url_for("main.dataset_detail", dataset_id=dataset.id))
    old_name, old_category = dataset.name, dataset.category
    dataset.name, dataset.category = name, category
    dataset.retention_until = dataset.created_at + timedelta(days=rule.retention_days)
    dataset.updated_at = utcnow()
    _audit("dataset_updated", "dataset", dataset.id, f"Имя: {old_name} → {name}; категория: {old_category} → {category}.")
    db.session.commit()
    flash("Метаданные набора обновлены.", "success")
    return redirect(url_for("main.dataset_detail", dataset_id=dataset.id))


@main.route("/datasets/<int:dataset_id>/replace", methods=["POST"])
@login_required
def dataset_replace_content(dataset_id):
    dataset = _visible_dataset(dataset_id)
    if not _can_edit(dataset) or dataset.state not in {"active", "archived"}:
        abort(403)
    uploaded = request.files.get("replacement_file")
    if not uploaded or not uploaded.filename:
        flash("Выберите CSV-файл для замены содержимого.", "error")
        return redirect(url_for("main.dataset_detail", dataset_id=dataset.id))
    if Path(uploaded.filename).suffix.casefold() != ".csv":
        flash("Для замены поддерживаются только файлы CSV.", "error")
        return redirect(url_for("main.dataset_detail", dataset_id=dataset.id))
    try:
        payload = uploaded.stream.read(current_app.config["MAX_CONTENT_LENGTH"] + 1)
        headers = dataset_fields(payload)
        if not payload or len(payload) > current_app.config["MAX_CONTENT_LENGTH"] or not headers:
            raise ValueError("Файл пуст, превышает ограничение по размеру или не содержит заголовков CSV.")
        old_digest = dataset.checksum_sha256
        previous = preserve_version(dataset, current_user())
        dataset.encrypted_payload = encrypt_bytes(payload)
        dataset.checksum_sha256 = hashlib.sha256(payload).hexdigest()
        dataset.size_bytes = len(payload)
        dataset.source_type = "upload"
        dataset.source_path = None
        dataset.media_type = "text/csv; charset=utf-8"
        dataset.state = "active" if dataset.state == "archived" else dataset.state
        dataset.updated_at = utcnow()
        dataset.last_accessed_at = utcnow()
        dataset.metadata_json = json.dumps({
            "columns": headers,
            "numeric_columns": numeric_columns(payload),
            "row_count_estimate": max(0, payload.count(b"\n") - 1),
            "source": "upload",
            "replaced_by": current_user().username,
            "previous_version_id": previous.id,
        }, ensure_ascii=False)
        _audit("dataset_content_replaced", "dataset", dataset.id, f"Обновлено содержимое CSV; SHA-256 {old_digest[:12]} → {dataset.checksum_sha256[:12]}.")
        db.session.commit()
        flash("Содержимое обновлено, метаданные и контрольная сумма пересчитаны.", "success")
    except ValueError as exc:
        db.session.rollback()
        flash(str(exc), "error")
    return redirect(url_for("main.dataset_detail", dataset_id=dataset.id))


@main.route("/datasets/<int:dataset_id>/download")
@login_required
def dataset_download(dataset_id):
    dataset = _visible_dataset(dataset_id)
    if not dataset.encrypted_payload or dataset.state == "deleted":
        flash("Содержимое удалено или недоступно.", "error")
        return redirect(url_for("main.dataset_detail", dataset_id=dataset.id))
    payload = decrypt_bytes(dataset.encrypted_payload)
    dataset.last_accessed_at = utcnow()
    _audit("dataset_downloaded", "dataset", dataset.id, "Выгружен оригинальный CSV.")
    db.session.commit()
    return send_file(io.BytesIO(payload), mimetype="text/csv", as_attachment=True, download_name=dataset.name)


@main.route("/datasets/<int:dataset_id>/request-delete", methods=["POST"])
@login_required
def request_dataset_deletion(dataset_id):
    dataset = _visible_dataset(dataset_id)
    if not _can_edit(dataset) or dataset.state == "deleted":
        abort(403)
    kind = request.form.get("kind", "delete")
    if kind not in {"delete", "archive"}:
        abort(400)
    pending = DeletionRequest.query.filter(DeletionRequest.dataset_id == dataset.id, DeletionRequest.status.in_(["pending", "approved"])).first()
    if pending:
        flash("Для этого набора уже есть незавершённый запрос.", "info")
    else:
        reason = request.form.get("reason", "").strip()[:500]
        deletion = DeletionRequest(dataset_id=dataset.id, requested_by_id=current_user().id, reason=reason, kind=kind)
        db.session.add(deletion)
        if kind == "delete":
            metadata = _parse_metadata(dataset)
            metadata["state_before_request"] = dataset.state
            dataset.metadata_json = json.dumps(metadata, ensure_ascii=False)
            dataset.state = "delete_requested"
        _audit("lifecycle_requested", "dataset", dataset.id, f"{kind}: {reason}")
        db.session.commit()
        flash("Запрос зарегистрирован и ожидает решения администратора хранилища.", "success")
    return redirect(url_for("main.dataset_detail", dataset_id=dataset.id))


@main.route("/lifecycle", methods=["GET", "POST"])
@roles_required("owner", "steward", "storage_admin")
def lifecycle():
    if request.method == "POST":
        action = request.form.get("action", "")
        if current_user().role not in STORAGE_ROLES and not (current_user().role == "steward" and action == "save_rules"):
            abort(403)
        if action == "archive_due":
            cutoff = utcnow()
            due = Dataset.query.filter(Dataset.state == "active", Dataset.retention_until.is_not(None), Dataset.retention_until <= cutoff).all()
            count = 0
            for dataset in due:
                rule = RetentionRule.query.filter_by(category=dataset.category).first()
                if rule and rule.archive_on_expiry:
                    dataset.state = "archived"
                    dataset.updated_at = cutoff
                    count += 1
                    _audit("dataset_archived", "dataset", dataset.id, "Архивировано по наступившему сроку хранения.")
            db.session.commit()
            flash(f"По правилам срока хранения архивировано наборов: {count}.", "success")
        elif action == "save_rules":
            updates = []
            for rule in RetentionRule.query.all():
                try:
                    days = int(request.form.get(f"days_{rule.id}", rule.retention_days))
                    if not 1 <= days <= 36500:
                        raise ValueError
                    updates.append((rule, days, request.form.get(f"archive_{rule.id}") == "on"))
                except ValueError:
                    flash(f"Срок хранения категории «{rule.category}» должен быть от 1 до 36500 дней.", "error")
                    return redirect(url_for("main.lifecycle"))
            for rule, days, archive in updates:
                rule.retention_days, rule.archive_on_expiry = days, archive
                for dataset in Dataset.query.filter_by(category=rule.category).filter(Dataset.state != "deleted").all():
                    dataset.retention_until = dataset.created_at + timedelta(days=days)
            _audit("retention_rules_updated", "retention", "all", "Изменены правила хранения.")
            db.session.commit()
            flash("Правила хранения сохранены.", "success")
        return redirect(url_for("main.lifecycle"))
    query = DeletionRequest.query
    if current_user().role == "owner":
        query = query.filter_by(requested_by_id=current_user().id)
    requests = query.order_by(DeletionRequest.requested_at.desc()).limit(100).all()
    rules = RetentionRule.query.order_by(RetentionRule.category).all()
    due_count = Dataset.query.filter(Dataset.state == "active", Dataset.retention_until.is_not(None), Dataset.retention_until <= utcnow()).count()
    return render_template("lifecycle.html", deletion_requests=requests, rules=rules, due_count=due_count)


@main.route("/deletions/<int:request_id>/<action>", methods=["POST"])
@roles_required("storage_admin")
def deletion_decision(request_id, action):
    deletion = db.session.get(DeletionRequest, request_id)
    if not deletion or action not in {"approve", "reject"} or deletion.status != "pending":
        abort(404)
    deletion.approved_by_id = current_user().id
    deletion.status = "approved" if action == "approve" else "rejected"
    if deletion.kind == "archive" and action == "approve":
        deletion.dataset.state = "archived"
        deletion.status = "completed"
    elif deletion.kind == "delete" and action == "reject":
        deletion.dataset.state = _parse_metadata(deletion.dataset).get("state_before_request", "active")
    _audit("deletion_approved" if action == "approve" else "deletion_rejected", "dataset", deletion.dataset_id, f"Решение по запросу {deletion.id}.")
    db.session.commit()
    flash(("Архивирование выполнено." if deletion.kind == "archive" else "Запрос одобрен. Для удаления потребуется подтверждение.") if action == "approve" else "Запрос отклонён.", "success")
    return redirect(url_for("main.lifecycle"))


@main.route("/deletions/<int:request_id>/execute", methods=["POST"])
@roles_required("storage_admin")
def execute_deletion(request_id):
    deletion = db.session.get(DeletionRequest, request_id)
    if not deletion or deletion.status != "approved" or deletion.kind != "delete":
        abort(404)
    if request.form.get("confirmation") != "УДАЛИТЬ":
        flash("Введите УДАЛИТЬ для подтверждения безопасного удаления содержимого.", "error")
        return redirect(url_for("main.lifecycle"))
    dataset = deletion.dataset
    previous_size = dataset.size_bytes
    dataset.encrypted_payload = None
    dataset.state = "deleted"
    dataset.updated_at = utcnow()
    deletion.status = "completed"
    deletion.updated_at = utcnow()
    _audit("dataset_content_deleted", "dataset", dataset.id, f"Содержимое удалено после подтверждения; освобождаемая ёмкость {previous_size} байт.")
    db.session.commit()
    flash("Содержимое набора удалено. Метаданные сохранены для аудита.", "success")
    return redirect(url_for("main.lifecycle"))


@main.route("/benchmarks")
@login_required
def benchmarks():
    datasets = dataset_scope(current_user()).filter(Dataset.state.in_(["active", "archived"]), Dataset.encrypted_payload.is_not(None)).order_by(Dataset.name).all()
    ids = [d.id for d in datasets]
    batches = BenchmarkBatch.query.filter(BenchmarkBatch.dataset_id.in_(ids)).order_by(BenchmarkBatch.created_at.desc()).limit(40).all() if ids else []
    return render_template("benchmarks/index.html", datasets=datasets, operations=OPERATIONS, batches=batches)


@main.route("/benchmarks/run", methods=["POST"])
@login_required
def benchmark_run():
    if current_user().role == "auditor":
        abort(403)
    try:
        dataset = _visible_dataset(int(request.form.get("dataset_id", "0")))
        if dataset.state not in {"active", "archived"} or not dataset.encrypted_payload:
            raise ValueError("Выберите доступный набор данных с сохранённым содержимым.")
        operation = request.form.get("operation", "")
        algorithms = request.form.getlist("algorithms")
        batch = run_comparison(
            dataset,
            request.form.get("column", ""),
            operation,
            algorithms,
            repeats=int(request.form.get("repeats", "3")),
            window=int(request.form.get("window", "20")),
            query_count=int(request.form.get("query_count", "100")),
            user_id=current_user().id,
        )
        _audit("benchmark_completed", "benchmark_batch", batch.id, f"Операция {operation}, строк данных {batch.input_size}, алгоритмов {len(batch.results)}.")
        db.session.commit()
        return redirect(url_for("main.benchmark_detail", batch_id=batch.id))
    except (ValueError, TypeError) as exc:
        db.session.rollback()
        flash(str(exc), "error")
        return redirect(url_for("main.benchmarks"))
    except Exception:
        db.session.rollback()
        current_app.logger.exception("Ошибка измерения алгоритмов")
        flash("Не удалось завершить сравнение. Проверьте файл и параметры запуска.", "error")
        return redirect(url_for("main.benchmarks"))


@main.route("/benchmarks/<batch_id>")
@login_required
def benchmark_detail(batch_id):
    batch = _ensure_dataset_access(db.session.get(BenchmarkBatch, batch_id))
    results = BenchmarkResult.query.filter_by(batch_id=batch.id).order_by(BenchmarkResult.elapsed_ms).all()
    if not results:
        abort(404)
    maxima = {
        "elapsed_ms": max((r.elapsed_ms for r in results), default=1) or 1,
        "cpu_ms": max((r.cpu_ms for r in results), default=1) or 1,
        "peak_memory_bytes": max((r.peak_memory_bytes for r in results), default=1) or 1,
        "energy_joules": max((r.energy_joules for r in results), default=1) or 1,
    }
    try:
        summary = json.loads(batch.summary_json or "{}")
    except json.JSONDecodeError:
        summary = {}
    return render_template("benchmarks/detail.html", batch=batch, results=results, maxima=maxima, summary=summary, operations=OPERATIONS, config=StorageSettings.query.first())


@main.route("/reports/results.csv")
@login_required
def results_csv():
    user = current_user()
    dataset_ids = [d.id for d in dataset_scope(user).all()]
    query = BenchmarkResult.query.join(BenchmarkBatch).filter(BenchmarkBatch.dataset_id.in_(dataset_ids)) if dataset_ids else BenchmarkResult.query.filter(False)
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["batch_id", "timestamp", "dataset", "operation", "algorithm", "input_count", "elapsed_ms_median", "cpu_ms_median", "peak_memory_bytes_median", "energy_joules_estimated", "energy_kwh_estimated", "carbon_grams_estimated", "relative_resource_score", "verified"])
    for result in query.order_by(BenchmarkResult.created_at.desc()).limit(10000).all():
        batch = result.batch
        writer.writerow([batch.id, batch.created_at.isoformat(), _csv_safe(batch.dataset.name), OPERATIONS.get(batch.operation, {}).get("title", batch.operation), _csv_safe(result.display_name), batch.input_size, f"{result.elapsed_ms:.6f}", f"{result.cpu_ms:.6f}", result.peak_memory_bytes, f"{result.energy_joules:.8f}", f"{result.energy_kwh:.12f}", f"{result.carbon_grams:.8f}", f"{result.resource_score:.3f}", "да" if result.verified else "нет"])
    response = make_response("\ufeff" + output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = "attachment; filename=algorithm_resource_results.csv"
    _audit("results_exported", "report", None, "Выгружена история сравнений в CSV.")
    db.session.commit()
    return response


@main.route("/audit")
@roles_required("auditor")
def audit_log():
    page = max(1, min(request.args.get("page", 1, type=int), 10000))
    pagination = AuditLog.query.order_by(AuditLog.created_at.desc()).paginate(page=page, per_page=50, error_out=False)
    return render_template("audit.html", logs=pagination.items, pagination=pagination)


@main.route("/admin/users", methods=["GET", "POST"])
@roles_required("admin")
def users_admin():
    if request.method == "POST":
        user = db.session.get(User, request.form.get("user_id", 0, type=int))
        if not user:
            abort(404)
        role = request.form.get("role", "owner")
        if role not in ROLE_LABELS:
            flash("Неизвестная роль пользователя.", "error")
            return redirect(url_for("main.users_admin"))
        active = request.form.get("active") == "on"
        if user.id == current_user().id and (role != "admin" or not active):
            flash("Нельзя отключить или понизить роль собственной учётной записи.", "error")
            return redirect(url_for("main.users_admin"))
        if user.role == "admin" and (role != "admin" or not active) and User.query.filter_by(role="admin", is_active=True).count() <= 1:
            flash("В системе должен оставаться хотя бы один активный администратор.", "error")
            return redirect(url_for("main.users_admin"))
        old = user.role
        user.role, user.is_active, user.updated_at = role, active, utcnow()
        _audit("user_permissions_changed", "user", user.id, f"Роль {old} → {role}; активен: {active}.")
        db.session.commit()
        flash("Права пользователя обновлены.", "success")
        return redirect(url_for("main.users_admin"))
    return render_template("admin_users.html", users=User.query.order_by(User.username).all(), roles=ROLE_LABELS)


@main.route("/admin/settings", methods=["GET", "POST"])
@roles_required("admin")
def settings_admin():
    settings = StorageSettings.query.first()
    if request.method == "POST":
        try:
            settings.cpu_power_watts = _bounded_float("cpu_power_watts", 1, 2000)
            settings.carbon_g_per_kwh = _bounded_float("carbon_g_per_kwh", 0, 5000)
            settings.storage_cost_per_gb_month = _bounded_float("storage_cost_per_gb_month", 0, 100000)
            settings.storage_energy_kwh_per_gb_month = _bounded_float("storage_energy_kwh_per_gb_month", 0, 10000)
            weights = [_bounded_float("weight_time", 0, 1), _bounded_float("weight_memory", 0, 1), _bounded_float("weight_energy", 0, 1)]
            if sum(weights) <= 0:
                raise ValueError("Сумма весов интегрального индекса должна быть больше нуля.")
            settings.weight_time, settings.weight_memory, settings.weight_energy = weights
            settings.author_name = request.form.get("author_name", "").strip()[:160]
            settings.author_group = request.form.get("author_group", "").strip()[:120]
            settings.author_school = request.form.get("author_school", "").strip()[:200]
            settings.author_contact = request.form.get("author_contact", "").strip()[:200]
            settings.author_experience = request.form.get("author_experience", "").strip()[:4000]
            settings.project_start_date = request.form.get("project_start_date", "").strip()[:20]
            settings.project_end_date = request.form.get("project_end_date", "").strip()[:20]
            settings.updated_at = utcnow()
            _audit("system_settings_updated", "settings", 1, "Изменены параметры модели ресурсов и карточка автора.")
            db.session.commit()
            flash("Параметры расчёта и карточка автора сохранены.", "success")
            return redirect(url_for("main.settings_admin"))
        except ValueError as exc:
            db.session.rollback()
            flash(str(exc), "error")
    return render_template("admin_settings.html", settings=settings)


def _bounded_float(key, low, high):
    try:
        value = float(request.form.get(key, ""))
    except ValueError as exc:
        raise ValueError(f"Поле {key} должно содержать число.") from exc
    if not low <= value <= high:
        raise ValueError(f"Поле {key} должно находиться в диапазоне от {low} до {high}.")
    return value


@main.route("/about")
@login_required
def about():
    settings = StorageSettings.query.first()
    return render_template("about.html", settings=settings)


@main.route("/backups", methods=["GET", "POST"])
@roles_required("storage_admin")
def backups():
    if request.method == "POST":
        action = request.form.get("action", "")
        try:
            if action == "create":
                record = create_backup(request.form.get("kind", "full"), current_user().username)
                _audit("backup_created", "backup", record["id"], f"Создана {record['kind']} резервная копия, SHA-256 {record['checksum']}.")
                db.session.commit()
                flash("Резервная копия создана и зашифрована.", "success")
            elif action == "verify":
                result = verify_backup(request.form.get("backup_id", ""))
                _audit("backup_verified", "backup", request.form.get("backup_id"), result["message"])
                db.session.commit()
                flash(result["message"], "success")
            elif action == "restore":
                if request.form.get("confirmation") != "ВОССТАНОВИТЬ":
                    flash("Введите ВОССТАНОВИТЬ для подтверждения замены текущей базы.", "error")
                else:
                    backup_id = request.form.get("backup_id", "")
                    actor_name = current_user().username
                    result = restore_backup(backup_id)
                    db.session.add(AuditLog(actor_name=actor_name, action="backup_restored", entity_type="backup", entity_id=backup_id, details=result["message"]))
                    db.session.commit()
                    session.pop("user_id", None)
                    flash(result["message"], "success")
            else:
                flash("Выберите действие с резервной копией.", "error")
        except ValueError as exc:
            db.session.rollback()
            flash(str(exc), "error")
        except OSError as exc:
            db.session.rollback()
            current_app.logger.exception("Ошибка резервного копирования")
            flash(f"Не удалось выполнить операцию с резервной копией: {exc}", "error")
        return redirect(url_for("main.backups"))
    return render_template("backups.html", backups=list_backups())


@main.route("/reports/storage.csv")
@roles_required("auditor")
def storage_csv():
    datasets = Dataset.query.order_by(Dataset.id).all()
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["id", "name", "category", "source", "owner", "bytes", "sha256", "created_at", "updated_at", "last_accessed_at", "retention_until", "state"])
    for dataset in datasets:
        writer.writerow([dataset.id, _csv_safe(dataset.name), _csv_safe(dataset.category), _csv_safe(dataset.source_type), _csv_safe(dataset.owner_name), dataset.size_bytes, dataset.checksum_sha256, dataset.created_at.isoformat(), dataset.updated_at.isoformat(), dataset.last_accessed_at.isoformat(), dataset.retention_until.isoformat() if dataset.retention_until else "", _csv_safe(dataset.state)])
    response = make_response("\ufeff" + output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = "attachment; filename=data_inventory.csv"
    _audit("inventory_exported", "report", None, "Выгружен отчёт по инвентаризации.")
    db.session.commit()
    return response
