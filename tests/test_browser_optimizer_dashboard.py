import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
from streamlit.testing.v1 import AppTest

from app.browser_optimizer import (
    get_dashboard_optimizer_state,
    request_dashboard_optimizer_trigger,
    save_dashboard_optimizer_settings,
    set_dashboard_protected_origin,
)
from app.database import connect, initialize_database
from dashboard import ops_dashboard
from dashboard.ops_dashboard import _browser_system_pressure


EXTENSION_ID = "a" * 32


class BrowserOptimizerDashboardTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database = Path(self.temporary_directory.name) / "dashboard.sqlite3"
        initialize_database(self.database)
        self.now = datetime.now(timezone.utc)

    def tearDown(self):
        self.temporary_directory.cleanup()

    def execute(self, query, parameters=()):
        with closing(connect(self.database)) as connection, connection:
            return connection.execute(query, parameters)

    def enable_extension(self):
        self.execute(
            """
            INSERT INTO browser_optimizer_settings (
                extension_id, enabled, updated_at
            ) VALUES (?, 1, ?)
            """,
            (EXTENSION_ID, self.now.isoformat()),
        )

    def add_tab(self, tab_id, origin, **overrides):
        values = {
            "active": 0,
            "pinned": 0,
            "audible": 0,
            "discarded": 0,
            "protected": 0,
            "status": "complete",
            "captured_at": self.now.isoformat(),
            **overrides,
        }
        self.execute(
            """
            INSERT INTO browser_tab_snapshots (
                extension_id, tab_id, origin, active, pinned, audible,
                discarded, protected, status, last_accessed, captured_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
            """,
            (
                EXTENSION_ID,
                tab_id,
                origin,
                values["active"],
                values["pinned"],
                values["audible"],
                values["discarded"],
                values["protected"],
                values["status"],
                values["captured_at"],
            ),
        )

    def test_dashboard_state_counts_fresh_tabs_and_hides_non_origin_data(self):
        self.enable_extension()
        self.add_tab(1, "https://eligible.example")
        self.add_tab(2, "https://local-protected.example", protected=1)
        self.add_tab(3, "https://dashboard-protected.example")
        self.add_tab(4, "https://active.example", active=1)
        self.add_tab(5, "https://pinned.example", pinned=1)
        self.add_tab(6, "https://audible.example", audible=1)
        self.add_tab(7, "https://discarded.example", discarded=1)
        self.add_tab(8, "https://loading.example", status="loading")
        self.add_tab(
            9,
            "https://stale.example",
            captured_at=(self.now - timedelta(minutes=5)).isoformat(),
        )
        set_dashboard_protected_origin(
            "https://dashboard-protected.example/",
            True,
            db_path=self.database,
        )
        self.execute(
            """
            INSERT INTO browser_optimization_events (
                extension_id, operation, tab_id, origin, action_attempted,
                result_code, occurred_at, completed_at, manual
            ) VALUES (?, 'discard_tab', 1, ?, 1, 'discarded', ?, ?, 1)
            """,
            (
                EXTENSION_ID,
                "https://eligible.example",
                self.now.isoformat(),
                self.now.isoformat(),
            ),
        )
        for offset, result_code, attempted, dry_run in (
            (1, "api_error", 1, 0),
            (2, "pending", 0, 0),
            (3, "dry_run", 0, 1),
        ):
            occurred_at = (self.now - timedelta(seconds=offset)).isoformat()
            self.execute(
                """
                INSERT INTO browser_optimization_events (
                    extension_id, operation, tab_id, origin, action_attempted,
                    result_code, occurred_at, completed_at, dry_run
                ) VALUES (?, 'discard_tab', 1, ?, ?, ?, ?, ?, ?)
                """,
                (
                    EXTENSION_ID,
                    "https://eligible.example",
                    attempted,
                    result_code,
                    occurred_at,
                    None if result_code == "pending" else occurred_at,
                    dry_run,
                ),
            )

        state = get_dashboard_optimizer_state(self.database)

        self.assertTrue(state["extension_connected"])
        self.assertEqual(
            state["tab_statistics"],
            {
                "total": 8,
                "active": 1,
                "inactive": 7,
                "pinned": 1,
                "audible": 1,
                "protected": 2,
                "discarded": 1,
                "eligible": 1,
            },
        )
        self.assertEqual(
            state["history"][0]["result"],
            "Succeeded (discard verified)",
        )
        self.assertEqual(state["history"][0]["origin"], "https://eligible.example")
        self.assertEqual(
            [row["result"] for row in state["history"]],
            [
                "Succeeded (discard verified)",
                "Failed (api error)",
                "Pending (not verified)",
                "Dry run (not attempted)",
            ],
        )
        self.assertNotIn("/path", str(state["history"]))

    def test_settings_and_manual_trigger_require_enabled_connected_extension(self):
        self.assertFalse(get_dashboard_optimizer_state(self.database)["enabled"])
        with self.assertRaisesRegex(ValueError, "paired browser optimizer"):
            save_dashboard_optimizer_settings(
                {"enabled": True},
                db_path=self.database,
            )
        with self.assertRaisesRegex(ValueError, "disabled"):
            request_dashboard_optimizer_trigger(self.database)

        self.enable_extension()
        saved = save_dashboard_optimizer_settings(
            {
                "enabled": True,
                "dry_run": True,
                "cpu_threshold": 90,
                "memory_threshold": 87,
                "consecutive_samples": 4,
                "cooldown_seconds": 600,
                "max_actions_per_cycle": 2,
            },
            db_path=self.database,
        )
        self.assertTrue(saved["enabled"])
        self.assertTrue(request_dashboard_optimizer_trigger(self.database)["accepted"])
        state = get_dashboard_optimizer_state(self.database)
        self.assertEqual(state["mode"], "Dry run")
        self.assertEqual(state["control"]["cpu_threshold"], 90)

    def test_protected_origin_requires_origin_only_and_is_normalized(self):
        origin = set_dashboard_protected_origin(
            "https://Keep.Example:443/",
            True,
            db_path=self.database,
        )
        self.assertEqual(origin, "https://keep.example")
        state = get_dashboard_optimizer_state(self.database)
        self.assertEqual(state["protected_origins"], ["https://keep.example"])
        with self.assertRaisesRegex(ValueError, "origin without URL details"):
            set_dashboard_protected_origin(
                "https://keep.example/private",
                True,
                db_path=self.database,
            )

    def test_system_pressure_requires_a_fresh_valid_sample(self):
        control = {"cpu_threshold": 85, "memory_threshold": 85}
        sample = pd.DataFrame(
            [
                {
                    "timestamp": self.now.isoformat(),
                    "cpu_usage": 90,
                    "memory_usage": 86,
                    "available_memory_mb": 2048,
                }
            ]
        )
        pressure = _browser_system_pressure(sample, control, now=self.now)
        self.assertEqual(pressure["status"], "CPU + RAM pressure")
        self.assertIsNone(
            _browser_system_pressure(
                sample,
                control,
                now=self.now + timedelta(minutes=2),
            )
        )

    def test_existing_browser_page_renders_optimizer_controls(self):
        original_database = ops_dashboard.DATABASE_FILE
        ops_dashboard.DATABASE_FILE = self.database
        try:
            app_test = AppTest.from_string(
                """
import pandas as pd
import dashboard.ops_dashboard as dashboard
dashboard.render_browser_discovery(pd.DataFrame())
"""
            ).run(timeout=30)
        finally:
            ops_dashboard.DATABASE_FILE = original_database

        self.assertEqual(list(app_test.exception), [])
        rendered_text = " ".join(
            [
                *(str(element.value) for element in app_test.markdown),
                *(str(element.label) for element in app_test.checkbox),
                *(str(element.label) for element in app_test.button),
            ]
        )
        self.assertIn("Automatic application discovery", rendered_text)
        self.assertIn("Browser resource optimization", rendered_text)
        self.assertIn("Enable autonomous optimization", rendered_text)
        self.assertIn("Run manual optimization evaluation", rendered_text)
        checkbox_values = {
            element.label: element.value for element in app_test.checkbox
        }
        self.assertFalse(checkbox_values["Enable autonomous optimization"])
        self.assertTrue(
            checkbox_values[
                "Dry-run mode (record candidates without sending Chrome commands)"
            ]
        )
        manual_button = next(
            button
            for button in app_test.button
            if button.label == "Run manual optimization evaluation"
        )
        app_test = manual_button.click().run(timeout=30)
        self.assertTrue(
            any(
                "Confirm the manual evaluation" in warning.value
                for warning in app_test.warning
            )
        )


if __name__ == "__main__":
    unittest.main()
