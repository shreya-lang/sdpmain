import json
import tempfile
import unittest
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from app.browser_discovery import generate_pairing_code, pair_extension
from app.browser_optimizer import (
    get_dashboard_optimizer_state,
    set_dashboard_protected_origin,
)
from app.database import connect, initialize_database
from app.main import app as flask_app


EXTENSION_ORIGIN = "chrome-extension://" + "a" * 32
VALID_TAB = {
    "tab_id": 41,
    "origin": "http://localhost:8501",
    "active": False,
    "pinned": False,
    "audible": False,
    "discarded": False,
    "protected": False,
    "status": "complete",
    "last_accessed": int(datetime.now(timezone.utc).timestamp() * 1000),
}


class BrowserOptimizerTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database = Path(self.temporary_directory.name) / "optimizer.sqlite3"
        initialize_database(self.database)
        self.previous_database_path = flask_app.config.get("SDP_DATABASE_PATH")
        flask_app.config["SDP_DATABASE_PATH"] = self.database
        self.client = flask_app.test_client()
        code = generate_pairing_code(self.database)
        self.token = pair_extension(code, EXTENSION_ORIGIN, db_path=self.database)
        self.headers = {
            "Origin": EXTENSION_ORIGIN,
            "Authorization": f"Bearer {self.token}",
        }

    def tearDown(self):
        if self.previous_database_path is None:
            flask_app.config.pop("SDP_DATABASE_PATH", None)
        else:
            flask_app.config["SDP_DATABASE_PATH"] = self.previous_database_path
        self.temporary_directory.cleanup()

    def post_json(self, path, payload, headers=None):
        return self.client.post(
            path,
            data=json.dumps(payload),
            content_type="application/json",
            headers=headers or self.headers,
        )

    def enable_optimizer(self):
        return self.post_json(
            "/api/browser-optimizer/settings",
            {"enabled": True},
        )

    def test_reenabling_optimizer_refreshes_extension_connection(self):
        self.assertEqual(self.enable_optimizer().status_code, 200)
        with closing(connect(self.database)) as connection, connection:
            connection.execute(
                """
                UPDATE browser_optimizer_settings
                SET updated_at = ?
                """,
                ("2000-01-01T00:00:00+00:00",),
            )

        response = self.enable_optimizer()

        self.assertEqual(response.status_code, 200)
        self.assertTrue(
            get_dashboard_optimizer_state(self.database)["extension_connected"]
        )

    def submit_snapshot(self, tab=None):
        return self.post_json(
            "/api/browser-optimizer/snapshots",
            {
                "captured_at": datetime.now(timezone.utc).isoformat(),
                "tabs": [dict(tab or VALID_TAB)],
            },
        )

    def test_authentication_and_explicit_wrong_origin_are_rejected(self):
        missing = self.client.get("/api/browser-optimizer/status")
        self.assertEqual(missing.status_code, 401)

        invalid = self.client.get(
            "/api/browser-optimizer/status",
            headers={"Authorization": "Bearer invalid"},
        )
        self.assertEqual(invalid.status_code, 401)

        wrong_origin = self.client.get(
            "/api/browser-optimizer/status",
            headers={
                "Origin": "chrome-extension://" + "b" * 32,
                "Authorization": f"Bearer {self.token}",
            },
        )
        self.assertEqual(wrong_origin.status_code, 401)

        omitted_origin = self.client.get(
            "/api/browser-optimizer/status",
            headers={"Authorization": f"Bearer {self.token}"},
        )
        self.assertEqual(omitted_origin.status_code, 200)

    def test_settings_snapshot_command_claim_result_and_history(self):
        status = self.client.get(
            "/api/browser-optimizer/status",
            headers=self.headers,
        )
        self.assertEqual(status.status_code, 200)
        self.assertFalse(status.json["enabled"])

        self.assertEqual(self.enable_optimizer().status_code, 200)
        snapshot = self.submit_snapshot()
        self.assertEqual(snapshot.status_code, 200)
        self.assertEqual(snapshot.json["tab_count"], 1)

        command_id = str(uuid.uuid4())
        payload = {
            "command_id": command_id,
            "operation": "discard_tab",
            "tab_id": VALID_TAB["tab_id"],
            "origin": VALID_TAB["origin"],
        }
        created = self.post_json("/api/browser-optimizer/commands", payload)
        self.assertEqual(created.status_code, 201)
        repeated = self.post_json("/api/browser-optimizer/commands", payload)
        self.assertEqual(repeated.status_code, 200)
        self.assertTrue(repeated.json["duplicate"])
        mismatched_duplicate = self.post_json(
            "/api/browser-optimizer/commands",
            {**payload, "origin": "http://localhost:8502"},
        )
        self.assertEqual(mismatched_duplicate.status_code, 409)

        poll = self.client.get(
            "/api/browser-optimizer/commands",
            headers=self.headers,
        )
        self.assertEqual(poll.status_code, 200)
        self.assertEqual(
            [command["command_id"] for command in poll.json["commands"]],
            [command_id],
        )
        self.assertEqual(poll.json["commands"][0]["source"], "manual")
        self.assertEqual(
            poll.json["commands"][0]["expected_last_accessed"],
            VALID_TAB["last_accessed"],
        )
        self.assertEqual(
            self.client.get(
                "/api/browser-optimizer/commands",
                headers=self.headers,
            ).json["commands"],
            [],
        )

        result_payload = {
            "command_id": command_id,
            "result_code": "discarded",
        }
        result = self.post_json(
            "/api/browser-optimizer/commands/results",
            result_payload,
        )
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json["status"], "succeeded")
        duplicate_result = self.post_json(
            "/api/browser-optimizer/commands/results",
            result_payload,
        )
        self.assertEqual(duplicate_result.status_code, 200)
        self.assertTrue(duplicate_result.json["duplicate"])

        history = self.client.get(
            "/api/browser-optimizer/history",
            headers=self.headers,
        )
        self.assertEqual(history.status_code, 200)
        self.assertEqual(history.json["actions"][0]["command_id"], command_id)
        self.assertTrue(history.json["actions"][0]["action_attempted"])
        self.assertEqual(history.json["actions"][0]["result_code"], "discarded")

    def test_dashboard_protection_cancels_pending_commands_and_syncs_extension(self):
        self.assertEqual(self.enable_optimizer().status_code, 200)
        self.assertEqual(self.submit_snapshot().status_code, 200)
        command_id = str(uuid.uuid4())
        created = self.post_json(
            "/api/browser-optimizer/commands",
            {
                "command_id": command_id,
                "operation": "discard_tab",
                "tab_id": VALID_TAB["tab_id"],
                "origin": VALID_TAB["origin"],
            },
        )
        self.assertEqual(created.status_code, 201)

        set_dashboard_protected_origin(
            VALID_TAB["origin"],
            True,
            db_path=self.database,
        )
        status = self.client.get("/api/browser-optimizer/status", headers=self.headers)
        commands = self.client.get(
            "/api/browser-optimizer/commands",
            headers=self.headers,
        )
        with closing(connect(self.database)) as connection:
            command = connection.execute(
                """
                SELECT status, result_code FROM browser_optimization_commands
                WHERE command_id = ?
                """,
                (command_id,),
            ).fetchone()

        self.assertEqual(status.json["protected_origins"], [VALID_TAB["origin"]])
        self.assertEqual(commands.json["commands"], [])
        self.assertEqual(tuple(command), ("skipped", "protected"))

    def test_autonomous_settings_are_disabled_by_default_and_validated(self):
        status = self.client.get(
            "/api/browser-optimizer/autonomous/status",
            headers=self.headers,
        )
        self.assertEqual(status.status_code, 200)
        self.assertFalse(status.json["enabled"])
        self.assertTrue(status.json["dry_run"])
        self.assertEqual(status.json["cpu_threshold"], 85)
        self.assertEqual(status.json["memory_threshold"], 85)

        rejected = self.post_json(
            "/api/browser-optimizer/autonomous/settings",
            {"enabled": True},
        )
        self.assertEqual(rejected.status_code, 409)

        self.enable_optimizer()
        self.assertEqual(self.submit_snapshot().status_code, 200)
        updated = self.post_json(
            "/api/browser-optimizer/autonomous/settings",
            {
                "enabled": True,
                "dry_run": False,
                "cpu_threshold": 90,
                "memory_threshold": 88,
                "consecutive_samples": 4,
                "cooldown_seconds": 600,
                "max_actions_per_cycle": 2,
            },
        )
        self.assertEqual(updated.status_code, 200)
        self.assertTrue(updated.json["enabled"])
        self.assertFalse(updated.json["dry_run"])

        invalid = self.post_json(
            "/api/browser-optimizer/autonomous/settings",
            {"cpu_threshold": float("nan")},
        )
        self.assertEqual(invalid.status_code, 400)
        invalid_samples = self.post_json(
            "/api/browser-optimizer/autonomous/settings",
            {"consecutive_samples": 2},
        )
        self.assertEqual(invalid_samples.status_code, 400)

    def test_manual_trigger_requires_enabled_connected_extension(self):
        self.assertEqual(
            self.post_json(
                "/api/browser-optimizer/autonomous/trigger",
                {},
            ).status_code,
            409,
        )
        self.enable_optimizer()
        self.submit_snapshot()
        self.post_json(
            "/api/browser-optimizer/autonomous/settings",
            {"enabled": True},
        )
        triggered = self.post_json(
            "/api/browser-optimizer/autonomous/trigger",
            {},
        )
        self.assertEqual(triggered.status_code, 202)
        self.assertTrue(triggered.json["manual_trigger_pending"])

    def test_failed_command_result_records_reason_and_attempt(self):
        self.enable_optimizer()
        self.submit_snapshot()
        command = {
            "command_id": str(uuid.uuid4()),
            "operation": "discard_tab",
            "tab_id": VALID_TAB["tab_id"],
            "origin": VALID_TAB["origin"],
        }
        self.assertEqual(
            self.post_json("/api/browser-optimizer/commands", command).status_code,
            201,
        )
        self.client.get("/api/browser-optimizer/commands", headers=self.headers)
        result = self.post_json(
            "/api/browser-optimizer/commands/results",
            {"command_id": command["command_id"], "result_code": "api_error"},
        )
        self.assertEqual(result.status_code, 200)
        history = self.client.get(
            "/api/browser-optimizer/history",
            headers=self.headers,
        )
        action = history.json["actions"][0]
        self.assertTrue(action["action_attempted"])
        self.assertEqual(action["failure_reason"], "Chrome did not confirm the requested discard.")

    def test_backend_connectivity_failure_records_no_chrome_attempt(self):
        self.enable_optimizer()
        self.submit_snapshot()
        command = {
            "command_id": str(uuid.uuid4()),
            "operation": "discard_tab",
            "tab_id": VALID_TAB["tab_id"],
            "origin": VALID_TAB["origin"],
        }
        self.post_json("/api/browser-optimizer/commands", command)
        self.client.get("/api/browser-optimizer/commands", headers=self.headers)
        result = self.post_json(
            "/api/browser-optimizer/commands/results",
            {
                "command_id": command["command_id"],
                "result_code": "api_error",
                "action_attempted": False,
            },
        )
        self.assertEqual(result.status_code, 200)
        history = self.client.get(
            "/api/browser-optimizer/history",
            headers=self.headers,
        )
        action = history.json["actions"][0]
        self.assertFalse(action["action_attempted"])
        self.assertIn("no Chrome action was attempted", action["failure_reason"])

    def test_disabling_extension_also_disables_autonomous_optimization(self):
        self.enable_optimizer()
        self.submit_snapshot()
        self.post_json(
            "/api/browser-optimizer/autonomous/settings",
            {"enabled": True},
        )
        disabled = self.post_json(
            "/api/browser-optimizer/settings",
            {"enabled": False},
        )
        self.assertEqual(disabled.status_code, 200)
        status = self.client.get(
            "/api/browser-optimizer/autonomous/status",
            headers=self.headers,
        )
        self.assertFalse(status.json["enabled"])

    def test_invalid_snapshots_and_commands_are_rejected(self):
        self.enable_optimizer()
        for invalid_tab in (
            {**VALID_TAB, "tab_id": True},
            {**VALID_TAB, "active": 0},
            {**VALID_TAB, "origin": "https://example.test/path?secret=1"},
            {**VALID_TAB, "origin": "https://user:pass@example.test"},
            {**VALID_TAB, "tab_id": 42, "title": "not permitted"},
        ):
            response = self.submit_snapshot(invalid_tab)
            self.assertEqual(response.status_code, 400)

        future_snapshot = self.post_json(
            "/api/browser-optimizer/snapshots",
            {
                "captured_at": "2999-01-01T00:00:00+00:00",
                "tabs": [],
            },
        )
        self.assertEqual(future_snapshot.status_code, 400)

        oversized = {
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "tabs": [dict(VALID_TAB) for _ in range(1001)],
        }
        self.assertEqual(
            self.post_json("/api/browser-optimizer/snapshots", oversized).status_code,
            400,
        )
        self.assertEqual(
            self.post_json(
                "/api/browser-optimizer/snapshots",
                {"captured_at": "x", "tabs": [], "padding": "x" * (256 * 1024)},
            ).status_code,
            400,
        )

        self.submit_snapshot()
        for command in (
            {
                "command_id": str(uuid.uuid4()),
                "operation": "close_tab",
                "tab_id": VALID_TAB["tab_id"],
                "origin": VALID_TAB["origin"],
            },
            {
                "command_id": "not-a-uuid",
                "operation": "discard_tab",
                "tab_id": VALID_TAB["tab_id"],
                "origin": VALID_TAB["origin"],
            },
        ):
            self.assertEqual(
                self.post_json("/api/browser-optimizer/commands", command).status_code,
                400,
            )

    def test_noneligible_and_duplicate_active_commands_are_rejected(self):
        self.enable_optimizer()
        self.assertEqual(
            self.submit_snapshot({**VALID_TAB, "protected": True}).status_code,
            200,
        )
        command = {
            "command_id": str(uuid.uuid4()),
            "operation": "discard_tab",
            "tab_id": VALID_TAB["tab_id"],
            "origin": VALID_TAB["origin"],
        }
        self.assertEqual(
            self.post_json("/api/browser-optimizer/commands", command).status_code,
            409,
        )

        self.submit_snapshot()
        self.assertEqual(
            self.post_json("/api/browser-optimizer/commands", command).status_code,
            201,
        )
        second_command = {
            **command,
            "command_id": str(uuid.uuid4()),
        }
        self.assertEqual(
            self.post_json("/api/browser-optimizer/commands", second_command).status_code,
            409,
        )
        self.assertEqual(
            self.post_json(
                "/api/browser-optimizer/commands/results",
                {"command_id": command["command_id"], "result_code": "discarded"},
            ).status_code,
            409,
        )

    def test_disabling_cancels_commands_that_have_not_been_claimed(self):
        self.enable_optimizer()
        self.submit_snapshot()
        command = {
            "command_id": str(uuid.uuid4()),
            "operation": "discard_tab",
            "tab_id": VALID_TAB["tab_id"],
            "origin": VALID_TAB["origin"],
        }
        self.assertEqual(
            self.post_json("/api/browser-optimizer/commands", command).status_code,
            201,
        )
        self.assertEqual(
            self.post_json(
                "/api/browser-optimizer/settings",
                {"enabled": False},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.post_json(
                "/api/browser-optimizer/settings",
                {"enabled": True},
            ).status_code,
            200,
        )
        polled = self.client.get(
            "/api/browser-optimizer/commands",
            headers=self.headers,
        )
        self.assertEqual(polled.json["commands"], [])

    def test_snapshot_storage_keeps_only_origin_metadata_and_existing_tables(self):
        self.enable_optimizer()
        self.assertEqual(self.submit_snapshot().status_code, 200)
        with closing(connect(self.database)) as connection:
            row = connection.execute(
                """
                SELECT origin, tab_id FROM browser_tab_snapshots
                """
            ).fetchone()
            application_count = connection.execute(
                "SELECT COUNT(*) AS count FROM applications"
            ).fetchone()["count"]
        self.assertEqual(row["origin"], VALID_TAB["origin"])
        self.assertEqual(row["tab_id"], VALID_TAB["tab_id"])
        self.assertGreaterEqual(application_count, 0)


if __name__ == "__main__":
    unittest.main()