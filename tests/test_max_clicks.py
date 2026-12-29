"""Tests for optional max_clicks cap on links (#95)."""
import hashlib, sqlite3, tempfile, unittest
from unittest.mock import patch
if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac("sha256", password, salt, 1, dklen)
import admin_panel, app as app_module, config, database
from routes.links import parse_max_clicks

class ParseMaxClicksTests(unittest.TestCase):
    def test_empty_means_no_cap(self):
        self.assertEqual(parse_max_clicks(""), (None, None))
        self.assertEqual(parse_max_clicks(None), (None, None))
    def test_valid_cap(self):
        self.assertEqual(parse_max_clicks("2"), (2, None))
    def test_zero_and_text_rejected(self):
        self.assertIsNotNone(parse_max_clicks("0")[1])
        self.assertIsNotNone(parse_max_clicks("abc")[1])

class MaxClicksRedirectTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.db_path = f"{self.tmp.name}/test.db"
        for mod in (database, admin_panel, config, app_module):
            p = patch.object(mod, "DATABASE", self.db_path); p.start(); self.addCleanup(p.stop)
        self.flask_app = app_module.create_app(); self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()
        conn = sqlite3.connect(self.db_path)
        conn.execute("INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)", ("alice", "a@example.com", "hash"))
        uid = conn.execute("SELECT id FROM users").fetchone()[0]
        self.link_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, returning_url, cta_url, behavior_rule, created_at, max_clicks) VALUES (?, ?, ?, ?, ?, ?, datetime('now'), ?)",
            (uid, "cap2", "https://example.com", "https://example.com", "https://example.com", "standard", 2)).lastrowid
        conn.commit(); conn.close()
    def _add_visit(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("INSERT INTO visits (link_id, session_id, ip_hash, user_agent, ts, behavior) VALUES (?, ?, ?, ?, datetime('now'), ?)",
                     (self.link_id, "s", "h", "ua", "Curious"))
        conn.commit(); conn.close()
    def test_below_cap_redirects_and_at_cap_expires(self):
        self._add_visit()
        resp = self.client.get("/r/cap2?direct=true")
        self.assertNotIn(b"click limit", resp.data)
        self._add_visit()
        resp = self.client.get("/r/cap2?direct=true")
        self.assertEqual(resp.status_code, 410)
        self.assertIn(b"click limit", resp.data)
        self.assertIn(b"Link Expired", resp.data)

    def test_aware_expires_at_timestamps_render_410_without_type_error(self):
        conn = sqlite3.connect(self.db_path)
        uid = conn.execute("SELECT id FROM users").fetchone()[0]
        for code, expires_at in (
            ("expz", "2020-01-01T00:00:00Z"),
            ("expoff", "2020-01-01T02:00:00+02:00"),
            ("expfut", "2099-01-01T00:00:00Z"),
        ):
            conn.execute(
                "INSERT INTO links (user_id, code, primary_url, returning_url, cta_url, "
                "behavior_rule, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, datetime('now'), ?)",
                (uid, code, "https://example.com", "https://example.com", "https://example.com", "standard", expires_at),
            )
        conn.commit()
        conn.close()

        for code in ("expz", "expoff"):
            with self.subTest(code=code):
                resp = self.client.get(f"/r/{code}?direct=true")
                self.assertEqual(resp.status_code, 410)
                self.assertIn(b"This link has expired", resp.data)

        future_resp = self.client.get("/r/expfut?direct=true")
        self.assertEqual(future_resp.status_code, 302)
        self.assertNotIn("/login", future_resp.headers["Location"])

    def test_analytics_handles_aware_visit_timestamps(self):
        conn = sqlite3.connect(self.db_path)
        uid = conn.execute("SELECT id FROM users").fetchone()[0]
        for ts in ("2026-12-20T10:00:00Z", "2026-12-20T12:00:00+02:00"):
            conn.execute(
                "INSERT INTO visits (link_id, session_id, ip_hash, user_agent, ts, behavior) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (self.link_id, "s", "h", "ua", ts, "Curious"),
            )
        conn.commit()
        conn.close()

        with self.client.session_transaction() as sess:
            sess[config.USER_SESSION_KEY] = uid

        resp = self.client.get("/links/cap2")
        self.assertEqual(resp.status_code, 200)

    def test_inactive_link_renders_410_instead_of_login_redirect(self):
        conn = sqlite3.connect(self.db_path)
        uid = conn.execute("SELECT id FROM users").fetchone()[0]
        link_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, returning_url, cta_url, "
            "behavior_rule, created_at, state) VALUES (?, ?, ?, ?, ?, ?, datetime('now'), ?)",
            (uid, "inact1", "https://example.com", "https://example.com", "https://example.com", "standard", "Active"),
        ).lastrowid
        # 20 suspicious visits with aware Z timestamps trigger kill-switch -> Inactive
        for idx in range(20):
            conn.execute(
                "INSERT INTO visits (link_id, session_id, ip_hash, user_agent, ts, behavior, is_suspicious) "
                "VALUES (?, ?, ?, ?, ?, ?, 1)",
                (link_id, f"s{idx}", f"h{idx}", "ua", "2026-12-20T00:00:00Z", "Curious"),
            )
        conn.commit()
        conn.close()

        resp = self.client.get("/r/inact1?direct=true")
        self.assertEqual(resp.status_code, 410)
        self.assertIn(b"Link Inactive", resp.data)
        self.assertNotIn("/login", resp.headers.get("Location", ""))


if __name__ == "__main__":
    unittest.main()