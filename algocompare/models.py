from datetime import datetime, timezone

from .extensions import db


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    full_name = db.Column(db.String(160), nullable=False, default="")
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(32), nullable=False, default="owner", index=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    must_change_password = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    def __repr__(self):
        return f"<User {self.username!r} ({self.role})>"


class Dataset(db.Model):
    __tablename__ = "datasets"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(240), nullable=False, index=True)
    category = db.Column(db.String(80), nullable=False, default="experiment", index=True)
    source_type = db.Column(db.String(24), nullable=False, default="upload")
    source_path = db.Column(db.String(1000), nullable=True)
    media_type = db.Column(db.String(120), nullable=False, default="text/csv")
    size_bytes = db.Column(db.Integer, nullable=False, default=0)
    checksum_sha256 = db.Column(db.String(64), nullable=False, index=True)
    owner_name = db.Column(db.String(160), nullable=False, default="")
    creator_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)
    last_accessed_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    retention_until = db.Column(db.DateTime, nullable=True, index=True)
    state = db.Column(db.String(24), nullable=False, default="active", index=True)
    encrypted_payload = db.Column(db.LargeBinary, nullable=True)
    metadata_json = db.Column(db.Text, nullable=False, default="{}")

    creator = db.relationship("User", foreign_keys=[creator_id])


class BenchmarkBatch(db.Model):
    __tablename__ = "benchmark_batches"

    id = db.Column(db.String(36), primary_key=True)
    dataset_id = db.Column(db.Integer, db.ForeignKey("datasets.id"), nullable=False, index=True)
    operation = db.Column(db.String(32), nullable=False, index=True)
    input_size = db.Column(db.Integer, nullable=False)
    input_bytes = db.Column(db.Integer, nullable=False)
    repeats = db.Column(db.Integer, nullable=False)
    window_size = db.Column(db.Integer, nullable=False, default=20)
    query_count = db.Column(db.Integer, nullable=False, default=0)
    creator_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    summary_json = db.Column(db.Text, nullable=False, default="{}")

    dataset = db.relationship("Dataset")
    creator = db.relationship("User", foreign_keys=[creator_id])
    results = db.relationship("BenchmarkResult", back_populates="batch", cascade="all, delete-orphan", order_by="BenchmarkResult.elapsed_ms")


class BenchmarkResult(db.Model):
    __tablename__ = "benchmark_results"

    id = db.Column(db.Integer, primary_key=True)
    batch_id = db.Column(db.String(36), db.ForeignKey("benchmark_batches.id"), nullable=False, index=True)
    algorithm = db.Column(db.String(80), nullable=False)
    display_name = db.Column(db.String(120), nullable=False)
    complexity = db.Column(db.String(80), nullable=False, default="")
    elapsed_ms = db.Column(db.Float, nullable=False)
    cpu_ms = db.Column(db.Float, nullable=False)
    peak_memory_bytes = db.Column(db.Integer, nullable=False)
    energy_joules = db.Column(db.Float, nullable=False)
    energy_kwh = db.Column(db.Float, nullable=False)
    carbon_grams = db.Column(db.Float, nullable=False)
    result_digest = db.Column(db.String(64), nullable=False)
    verified = db.Column(db.Boolean, nullable=False, default=False)
    resource_score = db.Column(db.Float, nullable=False, default=0)
    samples_json = db.Column(db.Text, nullable=False, default="{}")
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    batch = db.relationship("BenchmarkBatch", back_populates="results")


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    actor_name = db.Column(db.String(80), nullable=False, default="system")
    action = db.Column(db.String(120), nullable=False, index=True)
    entity_type = db.Column(db.String(80), nullable=False)
    entity_id = db.Column(db.String(80), nullable=True)
    details = db.Column(db.Text, nullable=False, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    actor = db.relationship("User", foreign_keys=[actor_id])


class RetentionRule(db.Model):
    __tablename__ = "retention_rules"

    id = db.Column(db.Integer, primary_key=True)
    category = db.Column(db.String(80), unique=True, nullable=False)
    retention_days = db.Column(db.Integer, nullable=False)
    archive_on_expiry = db.Column(db.Boolean, nullable=False, default=True)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)


class DeletionRequest(db.Model):
    __tablename__ = "deletion_requests"

    id = db.Column(db.Integer, primary_key=True)
    dataset_id = db.Column(db.Integer, db.ForeignKey("datasets.id"), nullable=False, index=True)
    requested_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    approved_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    status = db.Column(db.String(24), nullable=False, default="pending", index=True)
    kind = db.Column(db.String(16), nullable=False, default="delete")
    reason = db.Column(db.String(500), nullable=False, default="")
    requested_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    dataset = db.relationship("Dataset")
    requested_by = db.relationship("User", foreign_keys=[requested_by_id])
    approved_by = db.relationship("User", foreign_keys=[approved_by_id])


class StorageSettings(db.Model):
    __tablename__ = "storage_settings"

    id = db.Column(db.Integer, primary_key=True, default=1)
    cpu_power_watts = db.Column(db.Float, nullable=False, default=65.0)
    carbon_g_per_kwh = db.Column(db.Float, nullable=False, default=350.0)
    storage_cost_per_gb_month = db.Column(db.Float, nullable=False, default=0.023)
    storage_energy_kwh_per_gb_month = db.Column(db.Float, nullable=False, default=0.00625 / 12)
    weight_time = db.Column(db.Float, nullable=False, default=0.4)
    weight_memory = db.Column(db.Float, nullable=False, default=0.3)
    weight_energy = db.Column(db.Float, nullable=False, default=0.3)
    author_name = db.Column(db.String(160), nullable=False, default="Волков А. М.")
    author_group = db.Column(db.String(120), nullable=False, default="ИД23-2")
    author_school = db.Column(db.String(200), nullable=False, default="Финансовый университет при Правительстве Российской Федерации")
    author_contact = db.Column(db.String(200), nullable=False, default="233486@edu.fa.ru")
    author_experience = db.Column(db.Text, nullable=False, default="В проекте использованы Python, Flask, SQLAlchemy, SQLite, CSV, HTML, CSS, JavaScript, Git и средства криптографической защиты данных.")
    project_start_date = db.Column(db.String(20), nullable=False, default="16.12.2026")
    project_end_date = db.Column(db.String(20), nullable=False, default="17.12.2026")
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)
