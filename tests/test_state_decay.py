"""Regression tests ensuring natural STATE_DECAY_DAYS inactivity does not DDoS-lock links (#203)."""

import hashlib
import os
import sqlite3
import tempfile
import unittest
from datetime import timedelta
from unittest.mock import patch

import admin_panel
import app as app_module
import config
import database
from routes.links import _evaluate_and_persist_state
from utils import evaluate_state, evaluate_state_with_reason, utcnow


class StateDecayLockoutTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "decay.db")
        for mod in (database, admin_panel, config, app_module):
            patcher = patch.object(mod, "DATABASE", self.db_path)
            patcher.start()
            self.addCleanup(patcher.stop)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.db_path)
        self.free_uid = conn.execute(
            "INSERT INTO users (username, email, password_hash, membership_tier, is_premium) "
            "VALUES (?, ?, ?, 'free', 0)",
            ("free_user", "free@example.com", "hash"),
        ).lastrowid
        self.pro_uid = conn.execute(
            "INSERT INTO users (username, email, password_hash, membership_tier, is_premium, premium_expires_at) "
            "VALUES (?, ?, ?, 'elite_pro', 1, ?)",
            ("pro_user", "pro@example.com", "hash", (utcnow() + timedelta(days=30)).isoformat()),
        ).lastrowid
        self.api_token = "sli_decay_test_token_203"
        token_hash = hashlib.sha256(self.api_token.encode("utf-8")).hexdigest()
        conn.execute(
            "INSERT INTO api_keys (user_id, name, key_prefix, key_hash, created_at) "
            "VALUES (?, 'decay-key', 'sli_deca', ?, datetime('now'))",
            (self.free_uid, token_hash),
        )
        conn.commit()
        conn.close()

    def _add_link(self, user_id, code, state="Active"):
        conn = sqlite3.connect(self.db_path)
        link_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, returning_url, cta_url, "
            "behavior_rule, created_at, state, auto_disabled, protection_level) "
            "VALUES (?, ?, 'https://example.com/p', 'https://example.com/r', "
            "'https://example.com/c', 'standard', datetime('now'), ?, 0, 0)",
            (user_id, code, state),
        ).lastrowid
        conn.commit()
        conn.close()
        return link_id

    def _add_visit(self, link_id, ts_iso, is_suspicious=0):
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO visits (link_id, session_id, ip_hash, user_agent, ts, behavior, is_suspicious) "
            "VALUES (?, 's', 'h', 'ua', ?, 'Curious', ?)",
            (link_id, ts_iso, is_suspicious),
        )
        conn.commit()
        conn.close()

    def _get_link_state(self, link_id):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT state, auto_disabled, protection_level, ddos_detected_at, manually_paused "
            "FROM links WHERE id = ?",
            (link_id,),
        ).fetchone()
        conn.close()
        return dict(row)

    def _login(self, user_id):
        with self.client.session_transaction() as sess:
            sess[config.USER_SESSION_KEY] = user_id

    def test_decay_does_not_auto_disable_free_or_elite_pro_links(self):
        now = utcnow()
        old_ts = (now - timedelta(days=config.STATE_DECAY_DAYS + 2)).isoformat()

        for uid, code in ((self.free_uid, "decayfree"), (self.pro_uid, "decaypro")):
            with self.subTest(code=code):
                link_id = self._add_link(uid, code)
                self._add_visit(link_id, old_ts, is_suspicious=0)
                with self.flask_app.app_context():
                    self.assertEqual(
                        evaluate_state_with_reason(link_id, now),
                        ("Inactive", "decay"),
                    )
                    self.assertEqual(evaluate_state(link_id, now), "Inactive")
                    link = database.query_db(
                        "SELECT * FROM links WHERE id = ?", [link_id], one=True
                    )
                    new_state = _evaluate_and_persist_state(
                        link, now, {"health_kill_switch": 20}
                    )
                    self.assertEqual(new_state, "Inactive")

                row = self._get_link_state(link_id)
                self.assertEqual(row["state"], "Inactive")
                self.assertEqual(row["auto_disabled"], 0)
                self.assertEqual(row["protection_level"], 0)
                self.assertIsNone(row["ddos_detected_at"])

    def test_decayed_link_can_be_paused_and_resumed_via_web_and_api(self):
        now = utcnow()
        old_ts = (now - timedelta(days=config.STATE_DECAY_DAYS + 2)).isoformat()
        link_id = self._add_link(self.free_uid, "decayresume", state="Inactive")
        self._add_visit(link_id, old_ts, is_suspicious=0)

        self._login(self.free_uid)

        # Pause then resume via /toggle-link/<id>
        pause = self.client.post(f"/toggle-link/{link_id}")
        self.assertEqual(pause.status_code, 200)
        self.assertTrue(pause.get_json()["paused"])

        resume = self.client.post(f"/toggle-link/{link_id}")
        self.assertEqual(resume.status_code, 200)
        self.assertFalse(resume.get_json()["paused"])

        # Pause then resume via /links/bulk-status
        bulk_pause = self.client.post(
            "/links/bulk-status",
            json={"action": "pause", "link_ids": [link_id]},
        )
        self.assertEqual(bulk_pause.status_code, 200)
        bulk_resume = self.client.post(
            "/links/bulk-status",
            json={"action": "resume", "link_ids": [link_id]},
        )
        self.assertEqual(bulk_resume.status_code, 200)
        self.assertEqual(bulk_resume.get_json()["updated_count"], 1)

        # Set Active/Paused via PATCH /api/v1/links/<code>
        headers = {"Authorization": f"Bearer {self.api_token}"}
        api_pause = self.client.patch(
            "/api/v1/links/decayresume", json={"state": "Paused"}, headers=headers
        )
        self.assertEqual(api_pause.status_code, 200)
        api_resume = self.client.patch(
            "/api/v1/links/decayresume", json={"state": "Active"}, headers=headers
        )
        self.assertEqual(api_resume.status_code, 200)

    def test_kill_switch_still_auto_disables_and_blocks_resume(self):
        now = utcnow()
        now_iso = now.isoformat()
        link_id = self._add_link(self.pro_uid, "killpro")
        for _ in range(3):
            self._add_visit(link_id, now_iso, is_suspicious=1)

        with self.flask_app.app_context():
            self.assertEqual(
                evaluate_state_with_reason(link_id, now, {"health_kill_switch": 3}),
                ("Inactive", "kill_switch"),
            )
            link = database.query_db(
                "SELECT * FROM links WHERE id = ?", [link_id], one=True
            )
            new_state = _evaluate_and_persist_state(
                link, now, {"health_kill_switch": 3}
            )
            self.assertEqual(new_state, "Inactive")

        row = self._get_link_state(link_id)
        self.assertEqual(row["state"], "Inactive")
        self.assertEqual(row["auto_disabled"], 1)
        self.assertEqual(row["protection_level"], 5)
        self.assertIsNotNone(row["ddos_detected_at"])

        # Confirm normal resume remains blocked (409)
        self._login(self.pro_uid)
        bulk_resume = self.client.post(
            "/links/bulk-status",
            json={"action": "resume", "link_ids": [link_id]},
        )
        self.assertEqual(bulk_resume.status_code, 409)


if __name__ == "__main__":
    unittest.main()
