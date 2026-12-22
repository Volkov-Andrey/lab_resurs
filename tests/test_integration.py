import io
import json
import tempfile
import unittest
from pathlib import Path

from algocompare import create_app
from algocompare.extensions import db
from algocompare.models import BenchmarkBatch, Dataset, DeletionRequest, User
from algocompare.security import hash_password, verify_password
from algocompare.services.backups import create_backup, restore_backup, verify_backup
from algocompare.services.benchmarks import OPERATIONS, run_comparison
from algocompare.services.catalog import catalog_findings, ingest_dataset, inspect_quality, inventory_source_directory
from algocompare.services.documents import document_store


class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password = "TestPassword123!"
        cls.password_hash = hash_password(cls.password)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.app = create_app({"TESTING": True, "SECRET_KEY": "test-only"}, instance_path=self.temp.name)
        self.client = self.app.test_client()
        with self.app.app_context():
            self.ids = {}
            for role in ("owner", "steward", "storage_admin", "auditor"):
                user = User(username=role, full_name=role, role=role, password_hash=self.password_hash)
                db.session.add(user)
                db.session.flush()
                self.ids[role] = user.id
            db.session.commit()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()
        self.temp.cleanup()

    def login_as(self, role):
        with self.client.session_transaction() as session:
            session["user_id"] = self.ids[role]
            session["csrf_token"] = "test-csrf"

    def post(self, url, data=None):
        return self.client.post(url, data={"_csrf_token": "test-csrf", **(data or {})})

    def test_authentication_and_permissions(self):
        self.assertTrue(verify_password(self.password, self.password_hash))
        self.assertFalse(verify_password("wrong", self.password_hash))
        self.client.get("/login")
        with self.client.session_transaction() as session:
            token = session["csrf_token"]
        response = self.client.post("/login", data={"_csrf_token": token, "username": "owner", "password": self.password})
        self.assertEqual(response.status_code, 302)
        self.login_as("auditor")
        self.assertEqual(self.client.get("/audit?page=bad").status_code, 200)
        self.assertEqual(self.client.get("/dashboard?stale_days=bad").status_code, 200)
        self.assertEqual(self.client.get("/admin/users").status_code, 403)
        for path in ("/datasets", "/benchmarks", "/about", "/reports/results.csv", "/reports/storage.csv"):
            self.assertEqual(self.client.get(path).status_code, 200, path)
        self.assertEqual(self.post("/benchmarks/run").status_code, 403)
        self.assertEqual(self.client.post("/datasets").status_code, 400)

    def test_catalog_versions_and_lifecycle(self):
        self.login_as("owner")
        response = self.post("/datasets", {"category": "temporary", "dataset_file": (io.BytesIO(b"x,y\n1,2\n3,4\n"), "test.csv")})
        self.assertEqual(response.status_code, 302)
        dataset_id = int(response.location.rsplit("/", 1)[-1])
        self.assertEqual(self.post(f"/datasets/{dataset_id}/quality").status_code, 302)
        with self.app.app_context():
            dataset = db.session.get(Dataset, dataset_id)
            self.assertTrue(inspect_quality(dataset)["passed"])
            self.assertTrue(json.loads(dataset.metadata_json)["quality_report"]["passed"])
        self.post(f"/datasets/{dataset_id}/replace", {"replacement_file": (io.BytesIO(b"x,y\n5,6\n7,8\n"), "new.csv")})
        with self.app.app_context():
            dataset = db.session.get(Dataset, dataset_id)
            self.assertTrue(json.loads(dataset.metadata_json)["previous_version_id"])
        self.post(f"/datasets/{dataset_id}/request-delete", {"kind": "archive", "reason": "Проверка"})
        with self.app.app_context():
            request_id = DeletionRequest.query.filter_by(dataset_id=dataset_id).one().id
        self.login_as("storage_admin")
        self.post(f"/deletions/{request_id}/approve")
        with self.app.app_context():
            self.assertEqual(db.session.get(Dataset, dataset_id).state, "archived")
        self.login_as("owner")
        self.post(f"/datasets/{dataset_id}/request-delete", {"kind": "delete"})
        with self.app.app_context():
            request_id = DeletionRequest.query.filter_by(dataset_id=dataset_id, status="pending").one().id
        self.login_as("storage_admin")
        self.post(f"/deletions/{request_id}/approve")
        self.post(f"/deletions/{request_id}/execute", {"confirmation": "УДАЛИТЬ"})
        with self.app.app_context():
            self.assertIsNone(db.session.get(Dataset, dataset_id).encrypted_payload)

    def test_comparisons_and_backup_restore(self):
        with self.app.app_context():
            user = db.session.get(User, self.ids["owner"])
            dataset = ingest_dataset("bench.csv", b"x\n1\n2\n3\n2\n5\n", "experiment", "upload", user)
            db.session.commit()
            dataset_id = dataset.id
            for operation, spec in OPERATIONS.items():
                batch = run_comparison(dataset, "x", operation, [a["id"] for a in spec["algorithms"]], repeats=1, window=2)
                db.session.commit()
                self.assertTrue(all(result.verified for result in batch.results))
                self.assertIsNotNone(document_store().get(batch.id))
            full = create_backup("full", "test")
            dataset.name = "renamed.csv"
            db.session.commit()
            incremental = create_backup("incremental", "test")
            self.assertEqual(verify_backup(incremental["id"])["chain_length"], 2)
            dataset.name = "later.csv"
            db.session.commit()
            restore_backup(incremental["id"])
            self.assertEqual(db.session.get(Dataset, dataset_id).name, "renamed.csv")
            self.assertEqual(BenchmarkBatch.query.count(), 3)
            self.assertEqual(len(document_store().snapshot()), 3)
            path = Path(self.app.instance_path) / "backups" / full["filename"]
            path.write_bytes(b"corrupted")
            with self.assertRaises(ValueError):
                verify_backup(incremental["id"])

    def test_duplicates_and_inventory(self):
        with self.app.app_context():
            user = db.session.get(User, self.ids["owner"])
            a = ingest_dataset("dup.csv", b"x\n1\n2\n", "experiment", "upload", user)
            b = ingest_dataset("dup_copy.csv", b"x\n1\n2\n", "experiment", "upload", user)
            db.session.commit()
            findings = catalog_findings([a, b])
            self.assertEqual(findings["duplicate_count"], 1)
            self.assertEqual(findings["candidate_reclaim_bytes"], len(b"x\n1\n2\n"))
            source = Path(self.app.config["SOURCE_DIRECTORY"]) / "inventory.csv"
            source.write_bytes(b"x,y\n1,2\n3,4\n")
            added, changed, messages = inventory_source_directory(user)
            self.assertGreaterEqual(added, 1)
            self.assertFalse(messages)
            db.session.commit()
            source.write_bytes(b"x,y\n5,6\n7,8\n")
            _, changed, _ = inventory_source_directory(user)
            self.assertEqual(changed, 1)
            db.session.commit()
            record = Dataset.query.filter_by(source_path=str(source.resolve())).one()
            self.assertTrue(json.loads(record.metadata_json)["previous_version_id"])
            self.assertTrue(json.loads(record.metadata_json)["file_owner"])


if __name__ == "__main__":
    unittest.main()
