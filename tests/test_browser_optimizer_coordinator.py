import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.browser_optimizer_coordinator import BrowserOptimizationCoordinator
from app.database import connect, initialize_database


EXTENSION_ID = "a" * 32


class FakeClock:
    def __init__(self):
        self.current = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.current

    def advance(self, seconds):
        self.current += timedelta(seconds=seconds)


class BrowserOptimizationCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database = Path(self.temporary_directory.name) / "optimizer.sqlite3"
        initialize_database(self.database)
        self.clock = FakeClock()
        self.coordinator = BrowserOptimizationCoordinator(
            db_path=self.database,
            clock=self.clock,
        )
        self.enable_extension()
        self.enable_coordinator(dry_run=False)

    def tearDown(self):
        self.temporary_directory.cleanup()

    def enable_extension(self, updated_at=None):
        with closing(connect(self.database)) as connection, connection:
            connection.execute(
                """
                INSERT INTO browser_optimizer_settings (
                    extension_id, enabled, updated_at
                ) VALUES (?, 1, ?)
                ON CONFLICT(extension_id) DO UPDATE SET
                    enabled = 1, updated_at = excluded.updated_at
                """,
                (
                    EXTENSION_ID,
                    (updated_at or self.clock()).isoformat(),
                ),
            )

    def enable_coordinator(self, dry_run=True, **settings):
        values = {
            "enabled": 1,
            "dry_run": int(dry_run),
            **settings,
        }
        assignments = ", ".join(f"{key} = ?" for key in values)
        with closing(connect(self.database)) as connection, connection:
            connection.execute(
                "UPDATE browser_optimizer_control SET "
                f"{assignments} WHERE control_id = 1",
                tuple(values.values()),
            )

    def add_tab(self, tab_id=1, **overrides):
        snapshot = {
            "origin": f"https://site-{tab_id}.example.test",
            "active": 0,
            "pinned": 0,
            "audible": 0,
            "discarded": 0,
            "protected": 0,
            "status": "complete",
            "last_accessed": tab_id * 1000,
            "captured_at": self.clock().isoformat(),
            **overrides,
        }
        with closing(connect(self.database)) as connection, connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO browser_tab_snapshots (
                    extension_id, tab_id, origin, active, pinned, audible,
                    discarded, protected, status, last_accessed, captured_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    EXTENSION_ID,
                    tab_id,
                    snapshot["origin"],
                    snapshot["active"],
                    snapshot["pinned"],
                    snapshot["audible"],
                    snapshot["discarded"],
                    snapshot["protected"],
                    snapshot["status"],
                    snapshot["last_accessed"],
                    snapshot["captured_at"],
                ),
            )

    def sample(self, cpu=20, memory=50, available=8192):
        return self.coordinator.process_sample(
            cpu_usage=cpu,
            memory_usage=memory,
            available_memory_mb=available,
        )

    def read(self, query, parameters=()):
        with closing(connect(self.database)) as connection:
            return connection.execute(query, parameters).fetchall()

    def trigger_three_samples(self, cpu=20, memory=90, available=8192):
        self.sample(cpu, memory, available)
        self.sample(cpu, memory, available)
        return self.sample(cpu, memory, available)

    def test_healthy_system_does_not_create_optimization_cycles(self):
        for _ in range(5):
            result = self.sample(cpu=40, memory=60, available=8192)
        self.assertEqual(result["status"], "healthy")
        self.assertEqual(self.read("SELECT * FROM browser_optimization_cycles"), [])
        self.assertEqual(
            self.read("SELECT * FROM browser_optimization_commands"),
            [],
        )

    def test_sustained_ram_pressure_queues_limited_oldest_tabs(self):
        self.add_tab(1, last_accessed=3000)
        self.add_tab(2, last_accessed=1000)
        self.add_tab(3, last_accessed=2000)
        self.add_tab(4, last_accessed=None)
        self.enable_coordinator(dry_run=False, max_actions_per_cycle=3)

        self.sample(cpu=30, memory=90)
        self.sample(cpu=30, memory=90)
        self.assertEqual(
            self.read("SELECT command_id FROM browser_optimization_commands"),
            [],
        )
        result = self.sample(cpu=30, memory=90)

        commands = self.read(
            """
            SELECT tab_id, source, trigger_cpu, trigger_memory,
                   trigger_available_memory_mb, expected_last_accessed
            FROM browser_optimization_commands ORDER BY rowid
            """
        )
        self.assertEqual(result["status"], "queued")
        self.assertEqual([row["tab_id"] for row in commands], [2, 3, 1])
        self.assertTrue(all(row["source"] == "autonomous" for row in commands))
        self.assertTrue(all(row["trigger_cpu"] == 30 for row in commands))
        self.assertTrue(all(row["trigger_memory"] == 90 for row in commands))
        self.assertTrue(
            all(row["trigger_available_memory_mb"] == 8192 for row in commands)
        )
        self.assertEqual(
            [row["expected_last_accessed"] for row in commands],
            [1000, 2000, 3000],
        )

    def test_sustained_cpu_pressure_triggers_without_ram_pressure(self):
        self.add_tab()
        result = self.trigger_three_samples(cpu=90, memory=45, available=8192)
        self.assertEqual(result["commands_queued"], 1)
        command = self.read(
            "SELECT trigger_cpu, trigger_memory FROM browser_optimization_commands"
        )[0]
        self.assertEqual(tuple(command), (90, 45))

    def test_low_available_physical_memory_is_a_ram_pressure_signal(self):
        self.add_tab()
        result = self.trigger_three_samples(cpu=30, memory=60, available=512)
        self.assertEqual(result["commands_queued"], 1)

    def test_active_tab_is_never_selected(self):
        self.add_tab(active=1)
        result = self.trigger_three_samples()
        self.assertEqual(result["status"], "no_candidates")
        self.assertEqual(self.read("SELECT * FROM browser_optimization_commands"), [])

    def test_pinned_tab_is_never_selected(self):
        self.add_tab(pinned=1)
        self.trigger_three_samples()
        self.assertEqual(self.read("SELECT * FROM browser_optimization_commands"), [])

    def test_audible_tab_is_never_selected(self):
        self.add_tab(audible=1)
        self.trigger_three_samples()
        self.assertEqual(self.read("SELECT * FROM browser_optimization_commands"), [])

    def test_protected_tab_is_never_selected(self):
        self.add_tab(protected=1)
        self.trigger_three_samples()
        self.assertEqual(self.read("SELECT * FROM browser_optimization_commands"), [])

    def test_dashboard_protected_origin_is_never_selected(self):
        self.add_tab(1, origin="https://protected.example.test")
        with closing(connect(self.database)) as connection, connection:
            connection.execute(
                """
                INSERT INTO browser_optimizer_protected_origins (
                    origin, created_at
                ) VALUES (?, ?)
                """,
                ("https://protected.example.test", self.clock().isoformat()),
            )
        self.trigger_three_samples()
        self.assertEqual(self.read("SELECT * FROM browser_optimization_commands"), [])

    def test_restricted_and_unverified_tabs_are_never_selected(self):
        self.add_tab(1, origin="chrome://settings")
        self.add_tab(2, captured_at=(self.clock() - timedelta(minutes=2)).isoformat())
        self.trigger_three_samples()
        self.assertEqual(self.read("SELECT * FROM browser_optimization_commands"), [])

    def test_cooldown_prevents_a_second_cycle_while_pressure_continues(self):
        self.add_tab(1)
        self.add_tab(2)
        self.enable_coordinator(dry_run=False, max_actions_per_cycle=1)
        first = self.trigger_three_samples()
        self.assertEqual(first["commands_queued"], 1)

        self.clock.advance(30)
        second = self.sample(cpu=20, memory=90)
        self.assertEqual(second["status"], "cooldown")
        self.assertEqual(len(self.read("SELECT cycle_id FROM browser_optimization_cycles")), 1)
        self.assertEqual(len(self.read("SELECT command_id FROM browser_optimization_commands")), 1)

    def test_manual_trigger_runs_without_sustained_pressure(self):
        self.add_tab()
        self.enable_coordinator(dry_run=False, manual_trigger=1)
        result = self.sample(cpu=30, memory=50, available=8192)
        cycle = self.read(
            "SELECT manual, cpu_usage, memory_usage FROM browser_optimization_cycles"
        )[0]
        self.assertEqual(result["commands_queued"], 1)
        self.assertEqual(tuple(cycle), (1, 30, 50))

    def test_extension_disconnected_does_not_queue_commands(self):
        self.add_tab()
        self.enable_extension(
            updated_at=self.clock() - timedelta(minutes=2)
        )
        result = self.trigger_three_samples()
        self.assertEqual(result["status"], "extension_disconnected")
        self.assertEqual(self.read("SELECT * FROM browser_optimization_commands"), [])

    def test_unreported_autonomous_command_expires_without_action(self):
        self.add_tab()
        self.trigger_three_samples()
        self.clock.advance(121)
        self.sample(cpu=40, memory=60, available=8192)
        command = self.read(
            "SELECT status, result_code FROM browser_optimization_commands"
        )[0]
        event = self.read(
            """
            SELECT action_attempted, failure_reason
            FROM browser_optimization_events
            """
        )[0]
        self.assertEqual(tuple(command), ("failed", "api_error"))
        self.assertEqual(event["action_attempted"], 0)
        self.assertIn("did not report a result", event["failure_reason"])

    def test_dry_run_records_candidates_without_queueing_commands(self):
        self.add_tab()
        self.enable_coordinator(dry_run=True)
        result = self.trigger_three_samples()
        event = self.read(
            """
            SELECT action_attempted, dry_run, result_code, failure_reason,
                   trigger_cpu, trigger_memory, trigger_available_memory_mb
            FROM browser_optimization_events
            """
        )[0]
        self.assertEqual(result["status"], "dry_run")
        self.assertEqual(self.read("SELECT * FROM browser_optimization_commands"), [])
        self.assertEqual(tuple(event[:4]), (
            0,
            1,
            "dry_run",
            "Dry run; no Chrome command was queued.",
        ))
        self.assertEqual(tuple(event[4:]), (20.0, 90.0, 8192.0))

    def test_subsequent_samples_evaluate_resource_pressure_improvement(self):
        self.add_tab()
        self.trigger_three_samples(cpu=90, memory=90, available=512)
        with closing(connect(self.database)) as connection, connection:
            connection.execute(
                """
                UPDATE browser_optimization_cycles
                SET status = 'completed', evaluation_started_at = ?
                """,
                (self.clock().isoformat(),),
            )
        for _ in range(15):
            self.clock.advance(5)
            self.sample(cpu=50, memory=60, available=8192)
        result = self.read(
            "SELECT evaluation_sample_count, evaluation_result, evaluated_at "
            "FROM browser_optimization_cycles"
        )[0]
        self.assertEqual(result["evaluation_sample_count"], 15)
        self.assertEqual(result["evaluation_result"], "improved")
        self.assertIsNotNone(result["evaluated_at"])


if __name__ == "__main__":
    unittest.main()
