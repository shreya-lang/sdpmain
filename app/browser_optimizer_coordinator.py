import logging
import math
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from app.database import connect, initialize_database


LOGGER = logging.getLogger(__name__)
SNAPSHOT_MAX_AGE = timedelta(seconds=90)
COMMAND_MAX_AGE = timedelta(seconds=120)
AVAILABLE_MEMORY_FLOOR_MB = 1024
EVALUATION_SAMPLE_COUNT = 15


def _utc_now():
    return datetime.now(timezone.utc)


def _timestamp(value):
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _parse_timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _valid_origin(origin):
    if not isinstance(origin, str) or not origin or len(origin) > 2048:
        return False
    try:
        parsed = urlsplit(origin)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return False
        if parsed.username is not None or parsed.password is not None:
            return False
        return (
            parsed.path in {"", "/"}
            and not parsed.query
            and not parsed.fragment
            and f"{parsed.scheme}://{parsed.netloc}" == origin.rstrip("/")
        )
    except ValueError:
        return False


def _finite_number(value, label, minimum, maximum=None):
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < minimum
        or (maximum is not None and value > maximum)
    ):
        raise ValueError(f"{label} must be a finite number in range.")
    return float(value)


class BrowserOptimizationCoordinator:
    def __init__(self, db_path=None, clock=None):
        self.db_path = db_path
        self._clock = clock or _utc_now
        self._initialized = False
        self._consecutive_pressure_samples = 0

    def _ensure_database(self):
        if not self._initialized:
            initialize_database(self.db_path)
            self._initialized = True

    def _record_evaluation(self, connection, sample, now, control):
        cycle = connection.execute(
            """
            SELECT cycle_id, cpu_usage, memory_usage, available_memory_mb,
                   evaluation_sample_count, evaluation_cpu_sum,
                   evaluation_memory_sum, evaluation_available_memory_sum
            FROM browser_optimization_cycles
            WHERE evaluation_result IS NULL
              AND evaluation_started_at IS NOT NULL
            ORDER BY triggered_at DESC
            LIMIT 1
            """
        ).fetchone()
        if cycle is None:
            return

        sample_count = cycle["evaluation_sample_count"] + 1
        cpu_sum = cycle["evaluation_cpu_sum"] + sample["cpu_usage"]
        memory_sum = cycle["evaluation_memory_sum"] + sample["memory_usage"]
        available_sum = (
            cycle["evaluation_available_memory_sum"]
            + sample["available_memory_mb"]
        )
        if sample_count < EVALUATION_SAMPLE_COUNT:
            connection.execute(
                """
                UPDATE browser_optimization_cycles
                SET evaluation_sample_count = ?, evaluation_cpu_sum = ?,
                    evaluation_memory_sum = ?,
                    evaluation_available_memory_sum = ?
                WHERE cycle_id = ?
                """,
                (
                    sample_count,
                    cpu_sum,
                    memory_sum,
                    available_sum,
                    cycle["cycle_id"],
                ),
            )
            return

        average_cpu = cpu_sum / sample_count
        average_memory = memory_sum / sample_count
        average_available = available_sum / sample_count
        trigger_cpu = cycle["cpu_usage"]
        trigger_memory = cycle["memory_usage"]
        trigger_available = cycle["available_memory_mb"]
        cpu_cleared = (
            trigger_cpu >= control["cpu_threshold"]
            and average_cpu < control["cpu_threshold"]
        )
        trigger_ram_pressure = (
            trigger_memory >= control["memory_threshold"]
            or trigger_available <= AVAILABLE_MEMORY_FLOOR_MB
        )
        average_ram_pressure = (
            average_memory >= control["memory_threshold"]
            or average_available <= AVAILABLE_MEMORY_FLOOR_MB
        )
        ram_cleared = trigger_ram_pressure and not average_ram_pressure
        improved = (
            cpu_cleared
            or ram_cleared
            or average_cpu <= trigger_cpu - 5
            or average_memory <= trigger_memory - 5
            or average_available
            >= trigger_available + max(128, trigger_available * 0.05)
        )
        result = "improved" if improved else "unchanged"
        connection.execute(
            """
            UPDATE browser_optimization_cycles
            SET evaluation_sample_count = ?, evaluation_cpu_sum = ?,
                evaluation_memory_sum = ?,
                evaluation_available_memory_sum = ?,
                evaluation_result = ?, evaluated_at = ?
            WHERE cycle_id = ?
            """,
            (
                sample_count,
                cpu_sum,
                memory_sum,
                available_sum,
                result,
                _timestamp(now),
                cycle["cycle_id"],
            ),
        )
        LOGGER.info(
            "Browser optimization cycle %s: resource pressure %s after %s samples.",
            cycle["cycle_id"],
            result,
            sample_count,
        )

    @staticmethod
    def _expire_stale_commands(connection, now):
        cutoff = _timestamp(now - COMMAND_MAX_AGE)
        expired = connection.execute(
            """
            SELECT command_id, extension_id, operation, tab_id, origin,
                   cycle_id, created_at
            FROM browser_optimization_commands
            WHERE source = 'autonomous'
              AND status IN ('pending', 'claimed')
              AND created_at < ?
            """,
            (cutoff,),
        ).fetchall()
        if not expired:
            return

        completed_at = _timestamp(now)
        for command in expired:
            connection.execute(
                """
                UPDATE browser_optimization_commands
                SET status = 'failed', result_code = 'api_error', completed_at = ?
                WHERE command_id = ? AND status IN ('pending', 'claimed')
                """,
                (completed_at, command["command_id"]),
            )
            connection.execute(
                """
                UPDATE browser_optimization_events
                SET action_attempted = 0, result_code = 'api_error',
                    failure_reason = 'The extension did not report a result before the command expired.',
                    completed_at = ?
                WHERE command_id = ? AND result_code = 'pending'
                """,
                (completed_at, command["command_id"]),
            )
            connection.execute(
                """
                INSERT OR IGNORE INTO browser_optimization_actions (
                    command_id, extension_id, operation, tab_id, origin,
                    result_code, executed_at
                ) VALUES (?, ?, ?, ?, ?, 'api_error', ?)
                """,
                (
                    command["command_id"],
                    command["extension_id"],
                    command["operation"],
                    command["tab_id"],
                    command["origin"],
                    completed_at,
                ),
            )
        connection.execute(
            """
            UPDATE browser_optimization_cycles
            SET status = 'completed_with_failures',
                evaluation_started_at = COALESCE(evaluation_started_at, ?)
            WHERE status = 'queued'
              AND cycle_id IN (
                  SELECT DISTINCT cycle_id
                  FROM browser_optimization_commands
                  WHERE source = 'autonomous' AND cycle_id IS NOT NULL
              )
              AND NOT EXISTS (
                  SELECT 1 FROM browser_optimization_commands
                  WHERE browser_optimization_commands.cycle_id =
                        browser_optimization_cycles.cycle_id
                    AND status IN ('pending', 'claimed')
              )
            """,
            (completed_at,),
        )

    @staticmethod
    def _start_completed_cycle_evaluations(connection, now):
        completed_cycles = connection.execute(
            """
            SELECT cycle_id FROM browser_optimization_cycles
            WHERE status = 'queued' AND evaluation_started_at IS NULL
              AND NOT EXISTS (
                  SELECT 1 FROM browser_optimization_commands
                  WHERE browser_optimization_commands.cycle_id =
                        browser_optimization_cycles.cycle_id
                    AND status IN ('pending', 'claimed')
              )
            """
        ).fetchall()
        for row in completed_cycles:
            failed = connection.execute(
                """
                SELECT COUNT(*) AS count
                FROM browser_optimization_commands
                WHERE cycle_id = ? AND status != 'succeeded'
                """,
                (row["cycle_id"],),
            ).fetchone()["count"]
            connection.execute(
                """
                UPDATE browser_optimization_cycles
                SET status = ?, evaluation_started_at = ?
                WHERE cycle_id = ?
                """,
                (
                    "completed_with_failures" if failed else "completed",
                    _timestamp(now),
                    row["cycle_id"],
                ),
            )

    def _connected_extension(self, connection, now):
        rows = connection.execute(
            """
            SELECT extension_id, updated_at
            FROM browser_optimizer_settings
            WHERE enabled = 1
            ORDER BY updated_at DESC
            """
        ).fetchall()
        for row in rows:
            last_seen = _parse_timestamp(row["updated_at"])
            if (
                last_seen is not None
                and timedelta(0) <= now - last_seen <= SNAPSHOT_MAX_AGE
            ):
                return row["extension_id"]
        return None

    @staticmethod
    def _eligible_candidates(connection, extension_id, now):
        rows = connection.execute(
            """
            SELECT tab_id, origin, last_accessed, captured_at
            FROM browser_tab_snapshots
            WHERE extension_id = ?
              AND active = 0
              AND pinned = 0
              AND audible = 0
              AND discarded = 0
              AND protected = 0
              AND status = 'complete'
              AND NOT EXISTS (
                  SELECT 1 FROM browser_optimizer_protected_origins
                  WHERE browser_optimizer_protected_origins.origin =
                        browser_tab_snapshots.origin
              )
            """,
            (extension_id,),
        ).fetchall()
        candidates = []
        for row in rows:
            captured_at = _parse_timestamp(row["captured_at"])
            if (
                captured_at is None
                or not timedelta(0) <= now - captured_at <= SNAPSHOT_MAX_AGE
                or not _valid_origin(row["origin"])
            ):
                continue
            candidates.append(dict(row))
        candidates.sort(
            key=lambda tab: (
                tab["last_accessed"] is None,
                tab["last_accessed"] if tab["last_accessed"] is not None else 0,
                tab["tab_id"],
            )
        )
        return candidates

    def _insert_dry_run_event(
        self, connection, extension_id, cycle_id, tab, sample, manual, now
    ):
        connection.execute(
            """
            INSERT INTO browser_optimization_events (
                cycle_id, extension_id, operation, tab_id, origin,
                trigger_cpu, trigger_memory, trigger_available_memory_mb,
                manual, dry_run, action_attempted, result_code,
                failure_reason, occurred_at, completed_at
            ) VALUES (?, ?, 'discard_tab', ?, ?, ?, ?, ?, ?, 1, 0,
                      'dry_run', ?, ?, ?)
            """,
            (
                cycle_id,
                extension_id,
                tab["tab_id"],
                tab["origin"],
                sample["cpu_usage"],
                sample["memory_usage"],
                sample["available_memory_mb"],
                int(manual),
                "Dry run; no Chrome command was queued.",
                _timestamp(now),
                _timestamp(now),
            ),
        )

    @staticmethod
    def _queue_command(
        connection, extension_id, cycle_id, tab, sample, manual, now
    ):
        active = connection.execute(
            """
            SELECT 1 FROM browser_optimization_commands
            WHERE extension_id = ? AND tab_id = ? AND operation = 'discard_tab'
              AND status IN ('pending', 'claimed')
            LIMIT 1
            """,
            (extension_id, tab["tab_id"]),
        ).fetchone()
        if active:
            return False

        command_id = str(uuid.uuid4())
        created_at = _timestamp(now)
        connection.execute(
            """
            INSERT INTO browser_optimization_commands (
                command_id, extension_id, operation, tab_id, origin,
                status, created_at, source, expected_last_accessed, cycle_id,
                trigger_cpu, trigger_memory, trigger_available_memory_mb
            ) VALUES (?, ?, 'discard_tab', ?, ?, 'pending', ?, 'autonomous',
                      ?, ?, ?, ?, ?)
            """,
            (
                command_id,
                extension_id,
                tab["tab_id"],
                tab["origin"],
                created_at,
                tab["last_accessed"],
                cycle_id,
                sample["cpu_usage"],
                sample["memory_usage"],
                sample["available_memory_mb"],
            ),
        )
        connection.execute(
            """
            INSERT INTO browser_optimization_events (
                command_id, cycle_id, extension_id, operation, tab_id, origin,
                trigger_cpu, trigger_memory, trigger_available_memory_mb,
                manual, dry_run, action_attempted, result_code, occurred_at
            ) VALUES (?, ?, ?, 'discard_tab', ?, ?, ?, ?, ?, ?, 0, 0,
                      'pending', ?)
            """,
            (
                command_id,
                cycle_id,
                extension_id,
                tab["tab_id"],
                tab["origin"],
                sample["cpu_usage"],
                sample["memory_usage"],
                sample["available_memory_mb"],
                int(manual),
                created_at,
            ),
        )
        return True

    def process_sample(self, cpu_usage, memory_usage, available_memory_mb):
        sample = {
            "cpu_usage": _finite_number(cpu_usage, "CPU utilization", 0, 100),
            "memory_usage": _finite_number(
                memory_usage, "Memory utilization", 0, 100
            ),
            "available_memory_mb": _finite_number(
                available_memory_mb, "Available physical memory", 0
            ),
        }
        now = self._clock()
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("Coordinator clock must return a timezone-aware time.")
        now = now.astimezone(timezone.utc)
        self._ensure_database()

        with closing(connect(self.db_path)) as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._expire_stale_commands(connection, now)
            self._start_completed_cycle_evaluations(connection, now)
            control = connection.execute(
                "SELECT * FROM browser_optimizer_control WHERE control_id = 1"
            ).fetchone()
            if control is None or not control["enabled"]:
                self._consecutive_pressure_samples = 0
                connection.rollback()
                return {"status": "disabled", "commands_queued": 0}

            self._record_evaluation(connection, sample, now, control)
            cpu_pressure = sample["cpu_usage"] >= control["cpu_threshold"]
            ram_pressure = (
                sample["memory_usage"] >= control["memory_threshold"]
                or sample["available_memory_mb"] <= AVAILABLE_MEMORY_FLOOR_MB
            )
            under_pressure = cpu_pressure or ram_pressure
            if under_pressure:
                self._consecutive_pressure_samples += 1
            else:
                self._consecutive_pressure_samples = 0

            manual = bool(control["manual_trigger"])
            if not manual and (
                self._consecutive_pressure_samples
                < control["consecutive_samples"]
            ):
                connection.commit()
                return {
                    "status": "pressure" if under_pressure else "healthy",
                    "pressure_samples": self._consecutive_pressure_samples,
                    "commands_queued": 0,
                }

            last_cycle = _parse_timestamp(control["last_cycle_at"])
            cooldown_remaining = (
                control["cooldown_seconds"] - (now - last_cycle).total_seconds()
                if last_cycle is not None
                else 0
            )
            if cooldown_remaining > 0:
                connection.commit()
                return {
                    "status": "cooldown",
                    "cooldown_remaining_seconds": round(cooldown_remaining, 2),
                    "commands_queued": 0,
                }

            extension_id = self._connected_extension(connection, now)
            cycle_id = str(uuid.uuid4())
            occurred_at = _timestamp(now)
            connection.execute(
                """
                UPDATE browser_optimizer_control
                SET manual_trigger = 0, last_cycle_at = ?, updated_at = ?
                WHERE control_id = 1
                """,
                (occurred_at, occurred_at),
            )
            if manual:
                self._consecutive_pressure_samples = 0

            cycle_status = "extension_disconnected"
            candidates = []
            if extension_id is not None:
                candidates = self._eligible_candidates(
                    connection, extension_id, now
                )
                cycle_status = "no_candidates" if not candidates else "ready"

            selected = candidates[: control["max_actions_per_cycle"]]
            command_count = 0
            if extension_id is not None:
                if control["dry_run"]:
                    for tab in selected:
                        self._insert_dry_run_event(
                            connection,
                            extension_id,
                            cycle_id,
                            tab,
                            sample,
                            manual,
                            now,
                        )
                    cycle_status = (
                        "dry_run" if selected else "no_candidates"
                    )
                else:
                    for tab in selected:
                        command_count += int(
                            self._queue_command(
                                connection,
                                extension_id,
                                cycle_id,
                                tab,
                                sample,
                                manual,
                                now,
                            )
                        )
                    cycle_status = "queued" if command_count else "no_candidates"

            connection.execute(
                """
                INSERT INTO browser_optimization_cycles (
                    cycle_id, extension_id, triggered_at, cpu_usage,
                    memory_usage, available_memory_mb, manual, dry_run,
                    candidate_count, action_count, status, evaluation_started_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cycle_id,
                    extension_id,
                    occurred_at,
                    sample["cpu_usage"],
                    sample["memory_usage"],
                    sample["available_memory_mb"],
                    int(manual),
                    int(bool(control["dry_run"])),
                    len(candidates),
                    len(selected) if control["dry_run"] else command_count,
                    cycle_status,
                    occurred_at if command_count == 0 else None,
                ),
            )
            connection.commit()

        LOGGER.info(
            "Browser optimization cycle %s ended with status %s; %s command(s) queued.",
            cycle_id,
            cycle_status,
            command_count,
        )
        return {
            "status": cycle_status,
            "cycle_id": cycle_id,
            "candidate_count": len(candidates),
            "commands_queued": command_count,
            "dry_run": bool(control["dry_run"]),
        }
