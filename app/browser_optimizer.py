import ipaddress
import math
import re
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from flask import Blueprint, current_app, jsonify, request
from werkzeug.exceptions import BadRequest, RequestEntityTooLarge

from app.browser_discovery import (
    _authorize_discovery_request,
    _cors_allowed,
    _hash_secret,
)
from app.database import connect, initialize_database


MAX_SNAPSHOT_TABS = 1000
MAX_OPTIMIZER_PAYLOAD_BYTES = 256 * 1024
MAX_FUTURE_TIMESTAMP_SKEW = timedelta(minutes=5)
MAX_SNAPSHOT_AGE = timedelta(seconds=90)
MAX_COMMAND_BATCH = 100
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")
_RESULT_STATUS = {
    "discarded": "succeeded",
    "tab_missing": "failed",
    "state_changed": "skipped",
    "protected": "skipped",
    "already_discarded": "skipped",
    "api_error": "failed",
}
_RESULT_FAILURE_REASON = {
    "tab_missing": "The tab closed or is no longer available.",
    "state_changed": "The tab changed state before the discard was verified.",
    "protected": "A user protection prevented the discard.",
    "already_discarded": "The tab was already discarded.",
    "api_error": "Chrome did not confirm the requested discard.",
}


class _OptimizerExtensionUnavailable(ValueError):
    pass


browser_optimizer = Blueprint("browser_optimizer", __name__)


def _database_path():
    return current_app.config.get("SDP_DATABASE_PATH")


def _now():
    return datetime.now(timezone.utc)


def _timestamp(value=None):
    return (value or _now()).isoformat(timespec="microseconds")


def _parse_timestamp(value, label):
    if not isinstance(value, str) or not 1 <= len(value) <= 40:
        raise ValueError(f"{label} must be an ISO 8601 timestamp.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError(f"{label} must be an ISO 8601 timestamp.") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{label} must include a timezone.")
    parsed = parsed.astimezone(timezone.utc)
    if parsed > _now() + MAX_FUTURE_TIMESTAMP_SKEW:
        raise ValueError(f"{label} is too far in the future.")
    return parsed.isoformat()


def _snapshot_is_fresh(value):
    try:
        captured_at = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError):
        return False
    if captured_at.tzinfo is None or captured_at.utcoffset() is None:
        return False
    age = _now() - captured_at.astimezone(timezone.utc)
    return timedelta(0) <= age <= MAX_SNAPSHOT_AGE


def _config_number(value, name, minimum, maximum, integer=False):
    valid_type = isinstance(value, int) if integer else isinstance(value, (int, float))
    if (
        isinstance(value, bool)
        or not valid_type
        or not math.isfinite(value)
        or value < minimum
        or value > maximum
        or (integer and not isinstance(value, int))
    ):
        raise ValueError(f"{name} must be between {minimum} and {maximum}.")
    return int(value) if integer else float(value)


def _normalize_tab_origin(value):
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 2048
        or value != value.strip()
        or any(ord(char) < 32 for char in value)
        or "\\" in value
        or "?" in value
        or "#" in value
    ):
        raise ValueError("A valid HTTP(S) tab origin is required.")
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.casefold()
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as error:
        raise ValueError("Tab origin is malformed.") from error
    if (
        scheme not in {"http", "https"}
        or not parsed.netloc
        or not hostname
        or (port is not None and not 1 <= port <= 65535)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or "%" in hostname
    ):
        raise ValueError("Only an HTTP(S) origin without URL details is accepted.")
    hostname = hostname.rstrip(".").casefold()
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        try:
            hostname = hostname.encode("idna").decode("ascii").casefold()
        except UnicodeError as error:
            raise ValueError("Tab hostname is invalid.") from error
        labels = hostname.split(".")
        if (
            hostname != "localhost"
            and not hostname.endswith(".localhost")
            and (
                len(labels) < 2
                or len(hostname) > 253
                or any(
                    not label
                    or len(label) > 63
                    or not _HOST_LABEL.fullmatch(label)
                    for label in labels
                )
            )
        ):
            raise ValueError("Tab hostname is invalid.")
        host = hostname
    else:
        host = f"[{address.compressed}]" if address.version == 6 else str(address)
    default_port = 80 if scheme == "http" else 443
    authority = host if port is None or port == default_port else f"{host}:{port}"
    return f"{scheme}://{authority}"


def _validated_autonomous_settings(payload):
    allowed = {
        "enabled",
        "dry_run",
        "cpu_threshold",
        "memory_threshold",
        "consecutive_samples",
        "cooldown_seconds",
        "max_actions_per_cycle",
    }
    if not isinstance(payload, dict) or not payload or set(payload).difference(allowed):
        raise ValueError("Autonomous settings contain missing or unsupported fields.")
    values = {}
    for key, value in payload.items():
        if key in {"enabled", "dry_run"}:
            if not isinstance(value, bool):
                raise ValueError(f"{key} must be a boolean.")
            values[key] = int(value)
        elif key in {"cpu_threshold", "memory_threshold"}:
            values[key] = _config_number(value, key, 50, 100)
        elif key == "consecutive_samples":
            values[key] = _config_number(value, key, 3, 20, integer=True)
        elif key == "cooldown_seconds":
            values[key] = _config_number(value, key, 60, 3600, integer=True)
        elif key == "max_actions_per_cycle":
            values[key] = _config_number(value, key, 1, 10, integer=True)
    return values


def _apply_autonomous_settings(values, db_path, *, require_connected):
    initialize_database(db_path)
    updated_at = _timestamp()
    with closing(connect(db_path)) as connection:
        connection.execute("BEGIN IMMEDIATE")
        if values.get("enabled") == 1:
            extension = connection.execute(
                """
                SELECT updated_at FROM browser_optimizer_settings
                WHERE enabled = 1 ORDER BY updated_at DESC LIMIT 1
                """
            ).fetchone()
            if extension is None or (
                require_connected and not _snapshot_is_fresh(extension["updated_at"])
            ):
                connection.rollback()
                raise _OptimizerExtensionUnavailable(
                    "Enable and connect the paired browser optimizer before autonomy."
                )
        assignments = ", ".join(f"{key} = ?" for key in values)
        parameters = [*values.values(), updated_at]
        connection.execute(
            "UPDATE browser_optimizer_control SET "
            f"{assignments}, updated_at = ? WHERE control_id = 1",
            parameters,
        )
        if values.get("enabled") == 0:
            connection.execute(
                """
                UPDATE browser_optimization_commands
                SET status = 'cancelled'
                WHERE source = 'autonomous' AND status = 'pending'
                """
            )
            connection.execute(
                """
                UPDATE browser_optimization_events
                SET result_code = 'cancelled',
                    failure_reason = 'Autonomous optimization was disabled.',
                    completed_at = ?
                WHERE command_id IN (
                    SELECT command_id FROM browser_optimization_commands
                    WHERE source = 'autonomous' AND status = 'cancelled'
                ) AND result_code = 'pending'
                """,
                (updated_at,),
            )
            connection.execute(
                """
                UPDATE browser_optimizer_control SET manual_trigger = 0
                WHERE control_id = 1
                """
            )
        connection.commit()
    return {**values, "updated_at": updated_at}


def save_dashboard_optimizer_settings(payload, db_path=None):
    values = _validated_autonomous_settings(payload)
    return _apply_autonomous_settings(values, db_path, require_connected=True)


def request_dashboard_optimizer_trigger(db_path=None):
    initialize_database(db_path)
    now = _timestamp()
    with closing(connect(db_path)) as connection:
        connection.execute("BEGIN IMMEDIATE")
        control = connection.execute(
            "SELECT enabled FROM browser_optimizer_control WHERE control_id = 1"
        ).fetchone()
        extension = connection.execute(
            """
            SELECT updated_at FROM browser_optimizer_settings
            WHERE enabled = 1 ORDER BY updated_at DESC LIMIT 1
            """
        ).fetchone()
        if not control["enabled"]:
            connection.rollback()
            raise ValueError("Autonomous optimization is disabled.")
        if extension is None or not _snapshot_is_fresh(extension["updated_at"]):
            connection.rollback()
            raise ValueError("The browser extension is not connected.")
        connection.execute(
            """
            UPDATE browser_optimizer_control
            SET manual_trigger = 1, updated_at = ? WHERE control_id = 1
            """,
            (now,),
        )
        connection.commit()
    return {"accepted": True, "manual_trigger_pending": True}


def set_dashboard_protected_origin(origin, protected, db_path=None):
    if not isinstance(protected, bool):
        raise ValueError("Protection state must be a boolean.")
    normalized_origin = _normalize_tab_origin(origin)
    initialize_database(db_path)
    now = _timestamp()
    with closing(connect(db_path)) as connection:
        connection.execute("BEGIN IMMEDIATE")
        if protected:
            connection.execute(
                """
                INSERT OR IGNORE INTO browser_optimizer_protected_origins (
                    origin, created_at
                ) VALUES (?, ?)
                """,
                (normalized_origin, now),
            )
            connection.execute(
                """
                UPDATE browser_optimization_commands
                SET status = 'skipped', result_code = 'protected',
                    completed_at = ?
                WHERE origin = ? AND status = 'pending'
                """,
                (now, normalized_origin),
            )
            connection.execute(
                """
                UPDATE browser_optimization_events
                SET result_code = 'protected',
                    failure_reason = 'A dashboard protection prevents this action.',
                    completed_at = ?
                WHERE command_id IN (
                    SELECT command_id FROM browser_optimization_commands
                    WHERE origin = ? AND status = 'skipped'
                ) AND result_code = 'pending'
                """,
                (now, normalized_origin),
            )
        else:
            connection.execute(
                "DELETE FROM browser_optimizer_protected_origins WHERE origin = ?",
                (normalized_origin,),
            )
        connection.commit()
    return normalized_origin


def get_dashboard_optimizer_state(db_path=None, history_limit=100):
    if (
        isinstance(history_limit, bool)
        or not isinstance(history_limit, int)
        or not 1 <= history_limit <= 500
    ):
        raise ValueError("History limit must be between 1 and 500.")
    initialize_database(db_path)
    now = _now()
    with closing(connect(db_path)) as connection:
        control_row = connection.execute(
            "SELECT * FROM browser_optimizer_control WHERE control_id = 1"
        ).fetchone()
        extension_rows = connection.execute(
            """
            SELECT extension_id, enabled, updated_at
            FROM browser_optimizer_settings ORDER BY updated_at DESC
            """
        ).fetchall()
        protected_origins = [
            row["origin"]
            for row in connection.execute(
                """
                SELECT origin FROM browser_optimizer_protected_origins
                ORDER BY origin COLLATE NOCASE
                """
            ).fetchall()
        ]
        latest_cycle = connection.execute(
            """
            SELECT cycle_id, triggered_at, cpu_usage, memory_usage,
                   available_memory_mb, manual, dry_run, candidate_count,
                   action_count, status, evaluation_result, evaluated_at
            FROM browser_optimization_cycles
            ORDER BY triggered_at DESC LIMIT 1
            """
        ).fetchone()
        history_rows = connection.execute(
            """
            SELECT occurred_at, completed_at, operation, origin, result_code,
                   failure_reason, action_attempted, manual, dry_run,
                   trigger_cpu, trigger_memory, trigger_available_memory_mb
            FROM browser_optimization_events
            ORDER BY COALESCE(completed_at, occurred_at) DESC, event_id DESC
            LIMIT ?
            """,
            (history_limit,),
        ).fetchall()

        connected_extension = next(
            (
                row
                for row in extension_rows
                if row["enabled"] and _snapshot_is_fresh(row["updated_at"])
            ),
            None,
        )
        latest_extension = extension_rows[0] if extension_rows else None
        selected_extension_id = (
            connected_extension["extension_id"]
            if connected_extension
            else latest_extension["extension_id"]
            if latest_extension
            else None
        )
        snapshot_rows = (
            connection.execute(
                """
                SELECT tab_id, origin, active, pinned, audible, discarded,
                       protected, status, captured_at
                FROM browser_tab_snapshots WHERE extension_id = ?
                """,
                (selected_extension_id,),
            ).fetchall()
            if selected_extension_id
            else []
        )

    protected_origin_set = set(protected_origins)
    fresh_tabs = []
    for row in snapshot_rows:
        tab = dict(row)
        origin = tab["origin"]
        try:
            if _normalize_tab_origin(origin) != origin:
                continue
        except ValueError:
            continue
        if not _snapshot_is_fresh(tab["captured_at"]):
            continue
        fresh_tabs.append(tab)

    def count_tabs(predicate):
        return sum(bool(predicate(tab)) for tab in fresh_tabs)

    stats = {
        "total": len(fresh_tabs),
        "active": count_tabs(lambda tab: bool(tab["active"])),
        "inactive": count_tabs(lambda tab: not bool(tab["active"])),
        "pinned": count_tabs(lambda tab: bool(tab["pinned"])),
        "audible": count_tabs(lambda tab: bool(tab["audible"])),
        "protected": count_tabs(
            lambda tab: bool(tab["protected"])
            or tab["origin"] in protected_origin_set
        ),
        "discarded": count_tabs(lambda tab: bool(tab["discarded"])),
        "eligible": count_tabs(
            lambda tab: (
                not tab["active"]
                and not tab["pinned"]
                and not tab["audible"]
                and not tab["discarded"]
                and not tab["protected"]
                and tab["origin"] not in protected_origin_set
                and tab["status"] == "complete"
            )
        ),
    }

    control = dict(control_row)
    history = []
    for row in history_rows:
        event = dict(row)
        result_code = event["result_code"]
        attempted = bool(event["action_attempted"])
        if result_code == "discarded" and attempted:
            outcome = "Succeeded (discard verified)"
            reason = "Chrome confirmed the tab is discarded."
        elif result_code == "dry_run":
            outcome = "Dry run (not attempted)"
            reason = event["failure_reason"] or "No Chrome command was sent."
        elif result_code == "pending":
            outcome = "Pending (not verified)"
            reason = "Waiting for an extension result."
        elif result_code in {"protected", "state_changed", "already_discarded"}:
            outcome = f"Skipped ({result_code.replace('_', ' ')})"
            reason = event["failure_reason"] or "No Chrome discard was attempted."
        elif result_code in {"tab_missing", "api_error"}:
            outcome = f"Failed ({result_code.replace('_', ' ')})"
            reason = event["failure_reason"] or "Chrome did not verify the discard."
        elif result_code == "cancelled":
            outcome = "Cancelled (not verified)"
            reason = event["failure_reason"] or "The command was cancelled."
        elif result_code == "discarded":
            outcome = "Discard reported (unverified)"
            reason = event["failure_reason"] or "Chrome confirmation is unavailable."
        else:
            outcome = result_code.replace("_", " ").capitalize()
            reason = event["failure_reason"] or (
                "Requested manually."
                if event["manual"]
                else (
                    "System pressure triggered this cycle "
                    f"(CPU {event['trigger_cpu']}%, RAM {event['trigger_memory']}%)."
                )
            )
        origin = event["origin"]
        if origin:
            try:
                origin = _normalize_tab_origin(origin)
            except ValueError:
                origin = "Unavailable"
        history.append(
            {
                "timestamp": event["completed_at"] or event["occurred_at"],
                "origin": origin or "—",
                "action": "Discard tab" if event["operation"] == "discard_tab" else "—",
                "result": outcome,
                "reason": reason,
            }
        )

    enabled = bool(control["enabled"])
    dry_run = bool(control["dry_run"])
    return {
        "enabled": enabled,
        "dry_run": dry_run,
        "mode": "Disabled" if not enabled else "Dry run" if dry_run else "Live discard",
        "extension_enabled": bool(latest_extension and latest_extension["enabled"]),
        "extension_connected": connected_extension is not None,
        "last_seen_at": (
            connected_extension["updated_at"] if connected_extension else None
        ),
        "last_optimization_time": (
            latest_cycle["triggered_at"] if latest_cycle else None
        ),
        "control": control,
        "tab_statistics": stats,
        "protected_origins": protected_origins,
        "history": history,
    }


def validate_tab_snapshots(payload):
    if not isinstance(payload, dict) or set(payload) != {"captured_at", "tabs"}:
        raise ValueError("Snapshot payload must contain captured_at and tabs only.")
    captured_at = _parse_timestamp(payload["captured_at"], "Snapshot timestamp")
    tabs = payload["tabs"]
    if not isinstance(tabs, list) or len(tabs) > MAX_SNAPSHOT_TABS:
        raise ValueError(f"Snapshot must contain at most {MAX_SNAPSHOT_TABS} tabs.")

    validated = []
    seen_tab_ids = set()
    allowed_keys = {
        "tab_id",
        "origin",
        "active",
        "pinned",
        "audible",
        "discarded",
        "protected",
        "status",
        "last_accessed",
    }
    for tab in tabs:
        if not isinstance(tab, dict) or set(tab) != allowed_keys:
            raise ValueError("Each tab snapshot must contain only approved metadata.")
        tab_id = tab["tab_id"]
        if (
            isinstance(tab_id, bool)
            or not isinstance(tab_id, int)
            or not 0 <= tab_id <= 2_147_483_647
            or tab_id in seen_tab_ids
        ):
            raise ValueError("Tab IDs must be unique nonnegative integers.")
        seen_tab_ids.add(tab_id)
        flags = {}
        for field in ("active", "pinned", "audible", "discarded", "protected"):
            if not isinstance(tab[field], bool):
                raise ValueError(f"Tab {field} state must be a boolean.")
            flags[field] = int(tab[field])
        status = tab["status"]
        if not isinstance(status, str) or status not in {
            "loading",
            "complete",
            "unknown",
        }:
            raise ValueError("Tab status is not supported.")
        last_accessed = tab["last_accessed"]
        if last_accessed is not None and (
            isinstance(last_accessed, bool)
            or not isinstance(last_accessed, int)
            or last_accessed < 0
            or last_accessed > (_now().timestamp() + 300) * 1000
        ):
            raise ValueError("last_accessed must be a valid Unix timestamp in milliseconds.")
        validated.append(
            {
                "tab_id": tab_id,
                "origin": _normalize_tab_origin(tab["origin"]),
                **flags,
                "status": status,
                "last_accessed": (
                    int(last_accessed) if last_accessed is not None else None
                ),
                "captured_at": captured_at,
            }
        )
    return validated, captured_at


def _extension_id_from_request(db_path):
    authorization = request.headers.get("Authorization", "")
    scheme, _, token = authorization.partition(" ")
    if scheme.casefold() != "bearer" or not token:
        return None
    with closing(connect(db_path)) as connection:
        row = connection.execute(
            """
            SELECT extension_id FROM discovery_credentials
            WHERE token_hash = ? AND revoked_at IS NULL
            """,
            (_hash_secret(token),),
        ).fetchone()
    return row["extension_id"] if row else None


def _json_body():
    if (
        request.content_length is not None
        and request.content_length > MAX_OPTIMIZER_PAYLOAD_BYTES
    ):
        raise ValueError("Optimizer payload exceeds the size limit.")
    try:
        payload = request.get_json(silent=False)
    except BadRequest as error:
        raise ValueError("A valid JSON object is required.") from error
    if not isinstance(payload, dict):
        raise ValueError("A JSON object is required.")
    return payload


def _command_id(value):
    if not isinstance(value, str) or len(value) != 36:
        raise ValueError("Command ID must be a canonical UUID.")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError) as error:
        raise ValueError("Command ID must be a canonical UUID.") from error
    if str(parsed) != value:
        raise ValueError("Command ID must be a lowercase canonical UUID.")
    return value


def _limit(default=50):
    raw = request.args.get("limit")
    if raw is None:
        return default
    if not raw.isdigit() or not 1 <= int(raw) <= MAX_COMMAND_BATCH:
        raise ValueError(f"limit must be between 1 and {MAX_COMMAND_BATCH}.")
    return int(raw)


@browser_optimizer.before_request
def _authorize_optimizer_request():
    request.max_content_length = MAX_OPTIMIZER_PAYLOAD_BYTES
    return _authorize_discovery_request()


@browser_optimizer.errorhandler(RequestEntityTooLarge)
def _optimizer_payload_too_large(error):
    return (
        jsonify(
            error="Optimizer payload exceeds the size limit.",
            status_code=error.code,
        ),
        error.code,
    )


@browser_optimizer.after_request
def _optimizer_cors(response):
    origin = request.headers.get("Origin", "")
    if _cors_allowed(origin, _database_path()):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
        response.headers["Access-Control-Max-Age"] = "300"
        response.headers["Vary"] = "Origin"
    return response


@browser_optimizer.route(
    "/api/browser-optimizer/status",
    methods=["GET", "OPTIONS"],
)
def optimizer_status_route():
    if request.method == "OPTIONS":
        return "", 204
    db_path = _database_path()
    initialize_database(db_path)
    extension_id = _extension_id_from_request(db_path)
    heartbeat_at = _timestamp()
    with closing(connect(db_path)) as connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            """
            UPDATE browser_optimizer_settings
            SET updated_at = ?
            WHERE extension_id = ? AND enabled = 1
            """,
            (heartbeat_at, extension_id),
        )
        settings = connection.execute(
            """
            SELECT enabled, updated_at FROM browser_optimizer_settings
            WHERE extension_id = ?
            """,
            (extension_id,),
        ).fetchone()
        snapshot_count = connection.execute(
            """
            SELECT COUNT(*) AS count FROM browser_tab_snapshots
            WHERE extension_id = ?
            """,
            (extension_id,),
        ).fetchone()["count"]
        pending_count = connection.execute(
            """
            SELECT COUNT(*) AS count FROM browser_optimization_commands
            WHERE extension_id = ? AND status = 'pending'
            """,
            (extension_id,),
        ).fetchone()["count"]
        control = connection.execute(
            """
            SELECT enabled, dry_run, cpu_threshold, memory_threshold,
                   consecutive_samples, cooldown_seconds, max_actions_per_cycle,
                   manual_trigger, last_cycle_at, updated_at
            FROM browser_optimizer_control WHERE control_id = 1
            """
        ).fetchone()
        events = connection.execute(
            """
            SELECT command_id, operation, tab_id, origin, result_code,
                   COALESCE(completed_at, occurred_at) AS executed_at,
                   trigger_cpu, trigger_memory, trigger_available_memory_mb,
                   action_attempted, failure_reason, manual, dry_run
            FROM browser_optimization_events
            WHERE extension_id = ?
            ORDER BY COALESCE(completed_at, occurred_at) DESC, event_id DESC
            LIMIT 10
            """,
            (extension_id,),
        ).fetchall()
        protected_origins = [
            row["origin"]
            for row in connection.execute(
                """
                SELECT origin FROM browser_optimizer_protected_origins
                ORDER BY origin COLLATE NOCASE
                """
            ).fetchall()
        ]
        legacy_actions = connection.execute(
            """
            SELECT command_id, operation, tab_id, origin, result_code, executed_at
            FROM browser_optimization_actions
            WHERE extension_id = ?
            ORDER BY executed_at DESC LIMIT 10
            """,
            (extension_id,),
        ).fetchall()
        connection.commit()
    recent_actions = [dict(row) for row in events]
    event_command_ids = {
        row["command_id"] for row in events if row["command_id"] is not None
    }
    recent_actions.extend(
        dict(row)
        for row in legacy_actions
        if row["command_id"] not in event_command_ids
    )
    recent_actions.sort(
        key=lambda action: (action["executed_at"], action["command_id"] or ""),
        reverse=True,
    )
    return jsonify(
        enabled=bool(settings["enabled"]) if settings else False,
        updated_at=settings["updated_at"] if settings else None,
        snapshot_tab_count=snapshot_count,
        pending_command_count=pending_count,
        recent_actions=recent_actions[:10],
        protected_origins=protected_origins,
        autonomous={
            "enabled": bool(control["enabled"]),
            "dry_run": bool(control["dry_run"]),
            "cpu_threshold": control["cpu_threshold"],
            "memory_threshold": control["memory_threshold"],
            "consecutive_samples": control["consecutive_samples"],
            "cooldown_seconds": control["cooldown_seconds"],
            "max_actions_per_cycle": control["max_actions_per_cycle"],
            "manual_trigger_pending": bool(control["manual_trigger"]),
            "last_cycle_at": control["last_cycle_at"],
        },
    )


@browser_optimizer.route(
    "/api/browser-optimizer/settings",
    methods=["POST", "OPTIONS"],
)
def optimizer_settings_route():
    if request.method == "OPTIONS":
        return "", 204
    try:
        payload = _json_body()
        if set(payload) != {"enabled"} or not isinstance(payload["enabled"], bool):
            raise ValueError("Settings payload must contain a boolean enabled value.")
        extension_id = _extension_id_from_request(_database_path())
        updated_at = _timestamp()
        with closing(connect(_database_path())) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                INSERT INTO browser_optimizer_settings (extension_id, enabled, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(extension_id) DO UPDATE SET
                    enabled = excluded.enabled, updated_at = excluded.updated_at
                """,
                (extension_id, int(payload["enabled"]), updated_at),
            )
            if not payload["enabled"]:
                connection.execute(
                    """
                    UPDATE browser_optimization_commands
                    SET status = 'cancelled'
                    WHERE extension_id = ? AND status = 'pending'
                    """,
                    (extension_id,),
                )
                connection.execute(
                    """
                    UPDATE browser_optimization_events
                    SET result_code = 'cancelled',
                        failure_reason = 'Browser optimization was disabled.',
                        completed_at = ?
                    WHERE command_id IN (
                        SELECT command_id FROM browser_optimization_commands
                        WHERE extension_id = ? AND status = 'cancelled'
                    ) AND result_code = 'pending'
                    """,
                    (updated_at, extension_id),
                )
                connection.execute(
                    """
                    UPDATE browser_optimization_commands
                    SET status = 'cancelled'
                    WHERE extension_id = ? AND source = 'autonomous'
                      AND status = 'pending'
                    """,
                    (extension_id,),
                )
                connection.execute(
                    "DELETE FROM browser_tab_snapshots WHERE extension_id = ?",
                    (extension_id,),
                )
                connection.execute(
                    """
                    UPDATE browser_optimizer_control
                    SET enabled = 0, manual_trigger = 0, updated_at = ?
                    WHERE control_id = 1
                    """,
                    (updated_at,),
                )
            connection.commit()
        return jsonify(enabled=payload["enabled"], updated_at=updated_at)
    except ValueError as error:
        return jsonify(error=str(error)), 400


@browser_optimizer.route(
    "/api/browser-optimizer/snapshots",
    methods=["POST", "OPTIONS"],
)
def optimizer_snapshots_route():
    if request.method == "OPTIONS":
        return "", 204
    try:
        payload = _json_body()
        snapshots, captured_at = validate_tab_snapshots(payload)
        extension_id = _extension_id_from_request(_database_path())
        with closing(connect(_database_path())) as connection:
            connection.execute("BEGIN IMMEDIATE")
            enabled = connection.execute(
                """
                SELECT enabled FROM browser_optimizer_settings
                WHERE extension_id = ?
                """,
                (extension_id,),
            ).fetchone()
            if enabled is None or not enabled["enabled"]:
                connection.rollback()
                return jsonify(error="Browser optimization is disabled."), 409
            connection.execute(
                """
                UPDATE browser_optimizer_settings SET updated_at = ?
                WHERE extension_id = ?
                """,
                (_timestamp(), extension_id),
            )
            connection.execute(
                "DELETE FROM browser_tab_snapshots WHERE extension_id = ?",
                (extension_id,),
            )
            connection.executemany(
                """
                INSERT INTO browser_tab_snapshots (
                    extension_id, tab_id, origin, active, pinned, audible,
                    discarded, protected, status, last_accessed, captured_at
                ) VALUES (
                    :extension_id, :tab_id, :origin, :active, :pinned,
                    :audible, :discarded, :protected, :status, :last_accessed,
                    :captured_at
                )
                """,
                [
                    {"extension_id": extension_id, **snapshot}
                    for snapshot in snapshots
                ],
            )
            connection.commit()
        return jsonify(
            accepted=True,
            tab_count=len(snapshots),
            captured_at=captured_at,
        )
    except ValueError as error:
        return jsonify(error=str(error)), 400


@browser_optimizer.route(
    "/api/browser-optimizer/commands",
    methods=["GET", "POST", "OPTIONS"],
)
def optimizer_commands_route():
    if request.method == "OPTIONS":
        return "", 204
    db_path = _database_path()
    initialize_database(db_path)
    extension_id = _extension_id_from_request(db_path)
    if request.method == "POST":
        try:
            payload = _json_body()
            if set(payload) != {"command_id", "operation", "tab_id", "origin"}:
                raise ValueError("Command payload has missing or unsupported fields.")
            command_id = _command_id(payload["command_id"])
            operation = payload["operation"]
            if operation != "discard_tab":
                raise ValueError("Only the discard_tab operation is allowed.")
            tab_id = payload["tab_id"]
            if (
                isinstance(tab_id, bool)
                or not isinstance(tab_id, int)
                or not 0 <= tab_id <= 2_147_483_647
            ):
                raise ValueError("Tab ID must be a nonnegative integer.")
            origin = _normalize_tab_origin(payload["origin"])
            created_at = _timestamp()
            with closing(connect(db_path)) as connection:
                connection.execute("BEGIN IMMEDIATE")
                existing = connection.execute(
                    """
                    SELECT extension_id, operation, tab_id, origin, status
                    FROM browser_optimization_commands WHERE command_id = ?
                    """,
                    (command_id,),
                ).fetchone()
                if existing:
                    same_command = (
                        existing["extension_id"] == extension_id
                        and existing["operation"] == operation
                        and existing["tab_id"] == tab_id
                        and existing["origin"] == origin
                    )
                    connection.rollback()
                    if not same_command:
                        return jsonify(error="Command ID already exists with different data."), 409
                    return jsonify(
                        command_id=command_id,
                        status=existing["status"],
                        duplicate=True,
                    )
                settings = connection.execute(
                    """
                    SELECT enabled FROM browser_optimizer_settings
                    WHERE extension_id = ?
                    """,
                    (extension_id,),
                ).fetchone()
                if settings is None or not settings["enabled"]:
                    connection.rollback()
                    return jsonify(error="Browser optimization is disabled."), 409
                snapshot = connection.execute(
                    """
                    SELECT origin, active, pinned, audible, discarded, protected,
                           status, last_accessed, captured_at
                    FROM browser_tab_snapshots
                    WHERE extension_id = ? AND tab_id = ?
                    """,
                    (extension_id, tab_id),
                ).fetchone()
                if (
                    snapshot is None
                    or snapshot["origin"] != origin
                    or snapshot["active"]
                    or snapshot["pinned"]
                    or snapshot["audible"]
                    or snapshot["discarded"]
                    or snapshot["protected"]
                    or snapshot["status"] != "complete"
                    or not _snapshot_is_fresh(snapshot["captured_at"])
                    or connection.execute(
                        """
                        SELECT 1 FROM browser_optimizer_protected_origins
                        WHERE origin = ?
                        """,
                        (origin,),
                    ).fetchone()
                ):
                    connection.rollback()
                    return jsonify(error="Tab is not currently eligible for discard."), 409
                active = connection.execute(
                    """
                    SELECT 1 FROM browser_optimization_commands
                    WHERE extension_id = ? AND tab_id = ?
                      AND operation = 'discard_tab'
                      AND status IN ('pending', 'claimed')
                    LIMIT 1
                    """,
                    (extension_id, tab_id),
                ).fetchone()
                if active:
                    connection.rollback()
                    return jsonify(error="A discard command is already pending for this tab."), 409
                connection.execute(
                    """
                    INSERT INTO browser_optimization_commands (
                        command_id, extension_id, operation, tab_id, origin,
                        status, created_at, source, expected_last_accessed
                    ) VALUES (?, ?, ?, ?, ?, 'pending', ?, 'manual', ?)
                    """,
                    (
                        command_id,
                        extension_id,
                        operation,
                        tab_id,
                        origin,
                        created_at,
                        snapshot["last_accessed"],
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO browser_optimization_events (
                        command_id, extension_id, operation, tab_id, origin,
                        manual, result_code, occurred_at
                    ) VALUES (?, ?, ?, ?, ?, 1, 'pending', ?)
                    """,
                    (
                        command_id,
                        extension_id,
                        operation,
                        tab_id,
                        origin,
                        created_at,
                    ),
                )
                connection.commit()
            return jsonify(command_id=command_id, status="pending", duplicate=False), 201
        except ValueError as error:
            return jsonify(error=str(error)), 400

    try:
        limit = _limit()
    except ValueError as error:
        return jsonify(error=str(error)), 400
    with closing(connect(db_path)) as connection:
        connection.execute("BEGIN IMMEDIATE")
        settings = connection.execute(
            "SELECT enabled FROM browser_optimizer_settings WHERE extension_id = ?",
            (extension_id,),
        ).fetchone()
        if settings is None or not settings["enabled"]:
            connection.rollback()
            return jsonify(commands=[]), 200
        protected_commands = connection.execute(
            """
            SELECT command_id FROM browser_optimization_commands
            WHERE extension_id = ? AND status = 'pending'
              AND origin IN (
                  SELECT origin FROM browser_optimizer_protected_origins
              )
            """,
            (extension_id,),
        ).fetchall()
        if protected_commands:
            protected_at = _timestamp()
            connection.executemany(
                """
                UPDATE browser_optimization_commands
                SET status = 'skipped', result_code = 'protected',
                    completed_at = ?
                WHERE command_id = ? AND status = 'pending'
                """,
                [
                    (protected_at, row["command_id"])
                    for row in protected_commands
                ],
            )
            connection.executemany(
                """
                UPDATE browser_optimization_events
                SET action_attempted = 0, result_code = 'protected',
                    failure_reason = 'A dashboard protection prevents this action.',
                    completed_at = ?
                WHERE command_id = ? AND result_code = 'pending'
                """,
                [
                    (protected_at, row["command_id"])
                    for row in protected_commands
                ],
            )
        commands = connection.execute(
            """
            SELECT command_id, operation, tab_id, origin, created_at, source,
                   expected_last_accessed, cycle_id, trigger_cpu, trigger_memory,
                   trigger_available_memory_mb
            FROM browser_optimization_commands
            WHERE extension_id = ? AND status = 'pending'
            ORDER BY created_at, command_id LIMIT ?
            """,
            (extension_id, limit),
        ).fetchall()
        claimed_at = _timestamp()
        if commands:
            connection.executemany(
                """
                UPDATE browser_optimization_commands
                SET status = 'claimed', claimed_at = ?
                WHERE command_id = ? AND status = 'pending'
                """,
                [(claimed_at, row["command_id"]) for row in commands],
            )
        connection.commit()
    return jsonify(
        commands=[
            {**dict(row), "status": "claimed", "claimed_at": claimed_at}
            for row in commands
        ]
    )


@browser_optimizer.route(
    "/api/browser-optimizer/commands/results",
    methods=["POST", "OPTIONS"],
)
def optimizer_command_result_route():
    if request.method == "OPTIONS":
        return "", 204
    try:
        payload = _json_body()
        if set(payload) not in (
            {"command_id", "result_code"},
            {"command_id", "result_code", "action_attempted"},
        ):
            raise ValueError(
                "Result payload must contain command_id, result_code, "
                "and optional action_attempted only."
            )
        command_id = _command_id(payload["command_id"])
        result_code = payload["result_code"]
        if not isinstance(result_code, str) or result_code not in _RESULT_STATUS:
            raise ValueError("Optimization result is not supported.")
        action_attempted = payload.get(
            "action_attempted",
            result_code in {"discarded", "api_error"},
        )
        if not isinstance(action_attempted, bool):
            raise ValueError("action_attempted must be a boolean.")
        status = _RESULT_STATUS[result_code]
        extension_id = _extension_id_from_request(_database_path())
        executed_at = _timestamp()
        with closing(connect(_database_path())) as connection:
            connection.execute("BEGIN IMMEDIATE")
            command = connection.execute(
                """
                SELECT extension_id, operation, tab_id, origin, status, result_code,
                       created_at, source, cycle_id, trigger_cpu, trigger_memory,
                       trigger_available_memory_mb
                FROM browser_optimization_commands WHERE command_id = ?
                """,
                (command_id,),
            ).fetchone()
            if command is None or command["extension_id"] != extension_id:
                connection.rollback()
                return jsonify(error="Optimization command was not found."), 404
            if command["status"] == "cancelled":
                connection.rollback()
                return jsonify(
                    command_id=command_id,
                    status="cancelled",
                    duplicate=True,
                )
            if command["status"] in {"succeeded", "failed", "skipped"}:
                previous_event = connection.execute(
                    """
                    SELECT action_attempted FROM browser_optimization_events
                    WHERE command_id = ?
                    """,
                    (command_id,),
                ).fetchone()
                same_result = (
                    command["status"] == status
                    and command["result_code"] == result_code
                    and (
                        previous_event is None
                        or previous_event["action_attempted"]
                        == int(action_attempted)
                    )
                )
                expired_without_action = (
                    command["status"] == "failed"
                    and command["result_code"] == "api_error"
                    and previous_event is not None
                    and previous_event["action_attempted"] == 0
                    and not action_attempted
                    and result_code in {"state_changed", "api_error"}
                )
                connection.rollback()
                if not same_result and not expired_without_action:
                    return jsonify(error="Command result was already recorded differently."), 409
                return jsonify(command_id=command_id, status=status, duplicate=True)
            if command["status"] != "claimed":
                connection.rollback()
                return jsonify(error="Optimization command has not been claimed."), 409
            connection.execute(
                """
                UPDATE browser_optimization_commands
                SET status = ?, result_code = ?, completed_at = ?
                WHERE command_id = ? AND status = 'claimed'
                """,
                (status, result_code, executed_at, command_id),
            )
            connection.execute(
                """
                INSERT INTO browser_optimization_actions (
                    command_id, extension_id, operation, tab_id, origin,
                    result_code, executed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    command_id,
                    extension_id,
                    command["operation"],
                    command["tab_id"],
                    command["origin"],
                    result_code,
                    executed_at,
                ),
            )
            failure_reason = _RESULT_FAILURE_REASON.get(result_code)
            if result_code == "api_error" and not action_attempted:
                failure_reason = (
                    "The extension could not verify backend connectivity; "
                    "no Chrome action was attempted."
                )
            event_update = connection.execute(
                """
                UPDATE browser_optimization_events
                SET action_attempted = ?, result_code = ?, failure_reason = ?,
                    completed_at = ?
                WHERE command_id = ?
                """,
                (
                    int(action_attempted),
                    result_code,
                    failure_reason,
                    executed_at,
                    command_id,
                ),
            )
            if event_update.rowcount == 0:
                connection.execute(
                    """
                    INSERT INTO browser_optimization_events (
                        command_id, cycle_id, extension_id, operation, tab_id,
                        origin, trigger_cpu, trigger_memory,
                        trigger_available_memory_mb, manual, action_attempted,
                        result_code, failure_reason, occurred_at, completed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        command_id,
                        command["cycle_id"],
                        extension_id,
                        command["operation"],
                        command["tab_id"],
                        command["origin"],
                        command["trigger_cpu"],
                        command["trigger_memory"],
                        command["trigger_available_memory_mb"],
                        int(command["source"] != "autonomous"),
                        int(action_attempted),
                        result_code,
                        failure_reason,
                        command["created_at"],
                        executed_at,
                    ),
                )
            if command["cycle_id"]:
                remaining = connection.execute(
                    """
                    SELECT COUNT(*) AS count
                    FROM browser_optimization_commands
                    WHERE cycle_id = ? AND status IN ('pending', 'claimed')
                    """,
                    (command["cycle_id"],),
                ).fetchone()["count"]
                if remaining == 0:
                    failed = connection.execute(
                        """
                        SELECT COUNT(*) AS count
                        FROM browser_optimization_commands
                        WHERE cycle_id = ? AND status != 'succeeded'
                        """,
                        (command["cycle_id"],),
                    ).fetchone()["count"]
                    connection.execute(
                        """
                        UPDATE browser_optimization_cycles
                        SET status = ?,
                            evaluation_started_at = COALESCE(evaluation_started_at, ?)
                        WHERE cycle_id = ?
                        """,
                        (
                            "completed_with_failures" if failed else "completed",
                            executed_at,
                            command["cycle_id"],
                        ),
                    )
            connection.commit()
        return jsonify(command_id=command_id, status=status, duplicate=False)
    except ValueError as error:
        return jsonify(error=str(error)), 400


@browser_optimizer.route(
    "/api/browser-optimizer/autonomous/status",
    methods=["GET", "OPTIONS"],
)
def autonomous_optimizer_status_route():
    if request.method == "OPTIONS":
        return "", 204
    db_path = _database_path()
    initialize_database(db_path)
    with closing(connect(db_path)) as connection:
        control = connection.execute(
            "SELECT * FROM browser_optimizer_control WHERE control_id = 1"
        ).fetchone()
        extensions = connection.execute(
            """
            SELECT extension_id, enabled, updated_at
            FROM browser_optimizer_settings
            ORDER BY updated_at DESC
            """
        ).fetchall()
        last_cycle = connection.execute(
            """
            SELECT cycle_id, triggered_at, cpu_usage, memory_usage,
                   available_memory_mb, manual, dry_run, candidate_count,
                   action_count, status, evaluation_result, evaluated_at
            FROM browser_optimization_cycles
            ORDER BY triggered_at DESC LIMIT 1
            """
        ).fetchone()
        protected_origins = [
            row["origin"]
            for row in connection.execute(
                """
                SELECT origin FROM browser_optimizer_protected_origins
                ORDER BY origin COLLATE NOCASE
                """
            ).fetchall()
        ]
    connected = any(
        row["enabled"] and _snapshot_is_fresh(row["updated_at"])
        for row in extensions
    )
    return jsonify(
        enabled=bool(control["enabled"]),
        dry_run=bool(control["dry_run"]),
        cpu_threshold=control["cpu_threshold"],
        memory_threshold=control["memory_threshold"],
        consecutive_samples=control["consecutive_samples"],
        cooldown_seconds=control["cooldown_seconds"],
        max_actions_per_cycle=control["max_actions_per_cycle"],
        manual_trigger_pending=bool(control["manual_trigger"]),
        extension_connected=connected,
        protected_origins=protected_origins,
        last_cycle=dict(last_cycle) if last_cycle else None,
    )


@browser_optimizer.route(
    "/api/browser-optimizer/autonomous/settings",
    methods=["POST", "OPTIONS"],
)
def autonomous_optimizer_settings_route():
    if request.method == "OPTIONS":
        return "", 204
    try:
        payload = _json_body()
        values = _validated_autonomous_settings(payload)
        updated = _apply_autonomous_settings(
            values,
            _database_path(),
            require_connected=False,
        )
        return jsonify(**updated)
    except _OptimizerExtensionUnavailable as error:
        return jsonify(error=str(error)), 409
    except ValueError as error:
        return jsonify(error=str(error)), 400


@browser_optimizer.route(
    "/api/browser-optimizer/autonomous/trigger",
    methods=["POST", "OPTIONS"],
)
def autonomous_optimizer_trigger_route():
    if request.method == "OPTIONS":
        return "", 204
    try:
        payload = _json_body()
        if payload:
            raise ValueError("Manual trigger does not accept additional fields.")
        now = _timestamp()
        with closing(connect(_database_path())) as connection:
            connection.execute("BEGIN IMMEDIATE")
            control = connection.execute(
                """
                SELECT enabled, dry_run, last_cycle_at, cooldown_seconds
                FROM browser_optimizer_control WHERE control_id = 1
                """
            ).fetchone()
            extension = connection.execute(
                """
                SELECT updated_at FROM browser_optimizer_settings
                WHERE enabled = 1 ORDER BY updated_at DESC LIMIT 1
                """
            ).fetchone()
            if not control["enabled"]:
                connection.rollback()
                return jsonify(error="Autonomous optimization is disabled."), 409
            if extension is None or not _snapshot_is_fresh(extension["updated_at"]):
                connection.rollback()
                return jsonify(error="The browser extension is not connected."), 409
            connection.execute(
                """
                UPDATE browser_optimizer_control
                SET manual_trigger = 1, updated_at = ?
                WHERE control_id = 1
                """,
                (now,),
            )
            connection.commit()
        return jsonify(
            accepted=True,
            manual_trigger_pending=True,
            dry_run=bool(control["dry_run"]),
        ), 202
    except ValueError as error:
        return jsonify(error=str(error)), 400


@browser_optimizer.route(
    "/api/browser-optimizer/history",
    methods=["GET", "OPTIONS"],
)
def optimizer_history_route():
    if request.method == "OPTIONS":
        return "", 204
    try:
        limit = _limit()
    except ValueError as error:
        return jsonify(error=str(error)), 400
    extension_id = _extension_id_from_request(_database_path())
    with closing(connect(_database_path())) as connection:
        events = connection.execute(
            """
            SELECT command_id, operation, tab_id, origin, result_code,
                   COALESCE(completed_at, occurred_at) AS executed_at,
                   trigger_cpu, trigger_memory, trigger_available_memory_mb,
                   action_attempted, failure_reason, manual, dry_run
            FROM browser_optimization_events
            WHERE extension_id = ?
            ORDER BY COALESCE(completed_at, occurred_at) DESC, event_id DESC
            LIMIT ?
            """,
            (extension_id, limit),
        ).fetchall()
        legacy_actions = connection.execute(
            """
            SELECT command_id, operation, tab_id, origin, result_code, executed_at
            FROM browser_optimization_actions
            WHERE extension_id = ?
            ORDER BY executed_at DESC, command_id DESC LIMIT ?
            """,
            (extension_id, limit),
        ).fetchall()
    actions = [dict(row) for row in events]
    event_command_ids = {
        row["command_id"] for row in events if row["command_id"] is not None
    }
    actions.extend(
        dict(row)
        for row in legacy_actions
        if row["command_id"] not in event_command_ids
    )
    actions.sort(
        key=lambda action: (action["executed_at"], action["command_id"] or ""),
        reverse=True,
    )
    return jsonify(actions=actions[:limit])