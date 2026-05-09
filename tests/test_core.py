from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from dealroom import app_state, auth, risk_engine, storage


class CoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        db_path = Path(self.tempdir.name) / "dealroom.sqlite3"
        self.state = app_state.DemoState(
            config=app_state.AppConfig(
                data_dir=Path(self.tempdir.name),
                db_path=db_path,
                jwt_secret="test-secret",
            )
        )
        storage.init_db(self.state)
        self.conn = storage.connect(self.state)

    def tearDown(self) -> None:
        self.conn.close()
        self.tempdir.cleanup()

    def test_login_success(self) -> None:
        result = auth.login(self.conn, self.state, "ae", "ae123", "127.0.0.1")
        self.assertTrue(result.ok)
        self.assertIn("token", result.payload)

    def test_risk_scan_flags_deal(self) -> None:
        summary = risk_engine.run_scan(self.conn)
        self.assertGreaterEqual(summary["updated_deals"], 1)
        deal = storage.fetch_one(self.conn, "SELECT * FROM deals WHERE id = ?", ("deal_helix",))
        self.assertIn(deal["risk_severity"], risk_engine.SEVERITY_ORDER)


if __name__ == "__main__":
    unittest.main()

