
# SDP Intelligent AIOps Platform

An AI operations platform for system monitoring, multivariate anomaly detection,
root-cause analysis, incident management, predictive health trends, dependency
mapping, and safe recovery.

## Architecture

- `app/main.py` runs the Flask API on loopback (`127.0.0.1:5000` by default).
- `app/monitor.py` collects host and registered-application telemetry and
  coordinates anomaly detection, incident handling, RCA, recovery, and the
  opt-in browser optimizer.
- SQLite stores application, incident, telemetry, browser pairing, and optimizer
  state. The legacy system time series is also written to `data/metrics.csv`.
- `dashboard/app.py` runs the existing Streamlit operations dashboard; its
  pages use the shared database and existing application services.
- `browser_extension/` contains the Manifest V3 Chrome/Edge extension. It sends
  only origin-level discovery and tab-state metadata after the relevant user
  opt-ins. The Python backend queues commands; only the extension can call
  Chrome tab APIs.
- `testing_website/` contains bounded, loopback-only demo services and
  simulations.

## Requirements and installation

Use Python 3.11 and install the dependencies listed in `requirements.txt`.
Node.js is needed only for the browser-extension test. Chrome or Edge is needed
to load and manually exercise the extension.

From PowerShell at the repository root:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

If `py -3.11` is unavailable, create the environment with the full path to a
locally installed Python 3.11 executable. Use that environment's
`.\.venv\Scripts\python.exe` for the commands below; a virtual environment
created under another Windows user account may contain an invalid interpreter
path.

## Run locally

Run each long-lived process in a separate PowerShell terminal. The backend and
extension must use the same port; the default is 5000.

```powershell
.\.venv\Scripts\python.exe app\main.py
.\.venv\Scripts\python.exe app\monitor.py
.\.venv\Scripts\python.exe -m streamlit run dashboard\app.py --server.address 127.0.0.1 --server.port 8501
.\.venv\Scripts\python.exe -m streamlit run testing_website\test_app.py --server.address 127.0.0.1 --server.port 8502
```

The demo service on port 8502 is optional. `app/monitor.py` is required for live
dashboard telemetry; without it, the dashboard shows the latest saved reading
as stale and pauses live alerts. CPU, memory, and disk readings are normal
through 91%, warning above 91% through 94.9%, and critical at 95% or higher.
The monitor also collects HTTP/HTTPS telemetry for registered, enabled
applications into the shared SQLite database. The legacy Flask monitor remains
the sole monitor for the built-in Flask application; other registered
applications use independent workers and their configured intervals. Process
metrics are collected only for platform-owned applications with process
monitoring explicitly permitted and a verifiable process identity.
After 100 usable readings are available, anomaly detection trains and stores a
separate Isolation Forest model per application in SQLite. Models are reused
and retrained after the configured number of additional samples; per-reading
results and explanations are stored in `anomaly_results`. The legacy
`metrics.csv` detector remains available when running `ml/detect_anomalies.py`.
The anomaly timeline shows predictions from the latest 60 telemetry readings;
older predictions and incidents remain available in their history views. Run
anomaly detection or root-cause analysis from the Testing Control Panel to
refresh saved model output. Incident Management defaults to the last 24 hours.
Each newly detected application anomaly also triggers application-scoped RCA.
Reports use up to 30 minutes of that application's real telemetry, matching
anomaly results, and explicitly registered dependencies; reports are persisted
in the shared SQLite `root_cause_reports` table and deduplicated by application
and source timestamp. Process resource causes are considered only for platform-
owned applications with process monitoring permitted. Database causes are
reported only when database telemetry is present, and application error details
come from collected telemetry (the platform does not search arbitrary log
files). RCA confidence is an evidence score, not a probability, and its
recommendations do not execute recovery actions.
Significant anomalies at Medium severity or higher create application-scoped
incidents by default; callers can change the threshold through
`process_application_anomaly`. Repeated anomalies with the same application
and problem category update the ongoing incident, while resolved or closed
incidents do not absorb later occurrences. Incident severity changes and
lifecycle transitions are retained in the SQLite event timeline.

Keep `app/monitor.py` running for legacy Flask monitoring and recovery. When no
per-application recovery policy is configured, its existing guarded recovery
continues to restart Flask after failed health checks and after memory stays at
or above the configured threshold for 60 seconds. A configured application
policy takes precedence over that legacy automatic coordinator.
Verified successful recovery automatically resolves its matching incident;
failed or unverified recovery leaves the incident open. Memory workload test
start/stop outcomes also appear there as diagnostic activities, not recoveries.
Flask stop/restart verifies the service PID from its local metrics endpoint, with
a project-script and port check fallback when the endpoint is unavailable.
The Testing Control Panel's Flask stop button is also a recovery test: it records
the verified stop, then launches recovery, so Flask may come back immediately.

## Controlled local simulations

The project includes isolated e-commerce and video-streaming demo services. They
bind only to `127.0.0.1` (ports 5101 and 5102) and are registered as platform
owned only after their managed process and health endpoint have been verified.
They provide product/video listing and detail routes, search/cart or streaming
routes, and `/health`. External applications cannot be used as simulation
targets.

Run a confirmed scenario from the repository root:

```powershell
python -m testing_website.test_scenarios `
  --scenario high_api_latency `
  --application-id APP-SDP-DEMO-ECOMMERCE `
  --confirm
```

Available scenarios include normal operation, API latency, HTTP 500 errors,
bounded CPU and memory pressure, application downtime, database delay, worker
failure, and recovery verification after fault removal. The scenario report
records which telemetry, anomaly, RCA, incident, recovery, and final-health
stages actually completed. Anomaly detection uses real telemetry for model
training and explicitly opted-in simulation telemetry only for scoring. If
there is not enough real history to train the model, the report marks ML and
downstream stages incomplete rather than claiming success.

Workloads and faults are available through `testing_website.workload_generator`
and `testing_website.failure_simulator`. Starting either requires explicit
confirmation. Workloads are capped at 60 seconds, 20 requests per second, and
8 concurrent requests (high-volume workloads at 30 seconds). Faults are capped
at 30 seconds, CPU load at 50% of one core, memory at 64 MB, and endpoint delay
at 5 seconds. Fault resources are stopped and released on cleanup; the
`FailureSimulator.emergency_stop()` method stops all active faults managed by
that simulator instance. Simulation records and tagged telemetry are stored in
the shared SQLite database and remain distinguishable from normal monitoring
history.

## Application recovery policies

Application-specific recovery is disabled until a policy is explicitly
configured. External websites and APIs cannot receive recovery policies.
Automatic policies require a platform-owned application with the registry's
automatic-recovery permission. Process restarts additionally require a
controlled local application, process-monitoring permission, and a uniquely
verified process identity. Restart starts only the registered executable
directly (no shell and no caller-supplied command arguments); applications that
need custom launch arguments must be started by an administrator.

For example, after registering an owned controlled local application with
verified process identity and recovery permissions:

```python
from app.recovery_policy import configure_recovery_policy

configure_recovery_policy(
    application_id="APP-ID",
    automatic_recovery_enabled=True,
    permitted_actions=("retry_request", "restart_local_application"),
    required_approval_level="high_risk",
    max_retry_attempts=3,
    cooldown_seconds=60,
    verification_timeout_seconds=10,
)
```

By default, health-check retries may run automatically, while local restarts
require an approval recorded in SQLite. An operator can approve or reject a
request with `approve_recovery_request` or `reject_recovery_request`; execution
then requires `execute_approved_recovery`, which rechecks policy, incident
state, application health, and process ownership. Recovery attempts, approval
decisions, verification results, and escalations are retained in the central
database and incident timeline.

## Browser-based application discovery

The optional Chrome/Edge Manifest V3 extension discovers only the normalized
origin and hostname of completed top-level HTTP(S) navigations. It does not read
page content, paths, query strings, cookies, passwords, form values, or
authentication tokens. Incognito use is disabled. Browser discovery and
extension consent are both disabled until the user explicitly enables them.
Manual Application Registry entry remains available.

1. Start the Flask service and dashboard using the local run instructions.
2. From the repository root, run
   `.\.venv\Scripts\python.exe -m app.browser_discovery --pair`.
   Enter the one-time pairing code printed in the terminal into the extension
   popup within five minutes.
3. Open `chrome://extensions` in Chrome or `edge://extensions` in Edge, enable
   Developer mode, select **Load unpacked**, and choose the
   `browser_extension` folder.
4. In the dashboard's **Automatic Application Discovery** page, enable
   discovery. Then separately enable consent in the extension popup.
5. In that dashboard page, choose whether discovered sites should be
   automatically registered and whether registered discovered sites should
   be monitored. Both settings default to off. When automatic registration is
   off, new sites remain pending until approved.

The extension uses `webNavigation`, `storage`, and `scripting`, plus access to
the local Flask API at `127.0.0.1:5000`. Open-tab access and access to monitored
website pages are optional and requested only after the user initiates a scan
or authorizes page measurements. Pairing uses a short-lived, single-use code;
the database stores its hash and the paired extension token hash. The token
itself is stored in the browser's extension storage. The Flask discovery API
accepts requests only from loopback and the paired extension origin. If Chrome
omits the `Origin` header, the API identifies the paired extension by its
bearer token; rate limits still apply.

Separately authorized page measurements are reported per tab. They include an
opaque tab ID, the site origin, JavaScript heap usage when available, and
30-second main-thread long-task counts and duration. Tab titles and full URLs
are not collected. JavaScript heap is not total tab memory, and long-task
duration is not CPU usage; Chrome process CPU and resident memory remain
all-tabs aggregates because processes can be shared across tabs.

The extension's **Chrome tab state** section separately requests optional tab
access before collecting current HTTP(S) tab IDs, origins, active/pinned/audible/
discarded state, Chrome loading status, and `lastAccessed` when Chrome supplies
it. These snapshots stay in extension-local storage and are refreshed about
once per minute only after **Automatically refresh tab state each minute** is
explicitly enabled; it is off by default. A manual refresh collects one snapshot.
Tab state remains local unless Browser optimization is explicitly enabled. A
user can protect an individual tab ID or all tabs for a website origin.
Discarding is manual and requires confirmation; only inactive, unpinned, silent,
non-discarded, complete HTTP(S) tabs without a matching protection are
considered. State and protection are rechecked before Chrome's discard API is
called, and discarded state is verified afterward. No tab is closed and no
Chrome process is stopped.

Browser optimization and autonomous optimization are both disabled by default.
When browser optimization is enabled in the extension popup, the extension sends
origin-only tab snapshots and polls authenticated commands. Phase 2 manual
`discard_tab` commands remain available from the popup and require confirmation.
The backend never directly controls Chrome.

Autonomous optimization requires a separate explicit opt-in in the extension
popup. It uses system CPU utilization, physical memory utilization, and available
physical memory from the existing five-second monitor; it does not use JavaScript
heap measurements as physical tab memory. Defaults are 85% CPU or RAM pressure,
three consecutive pressure samples, a five-minute cooldown, and at most three
tab actions per cycle. Available physical memory at or below 1 GiB is treated as
additional RAM pressure. Dry-run mode is enabled by default and records eligible
candidates without sending Chrome commands. Turning off dry-run requires
confirmation.

The coordinator selects fresh snapshots for inactive, unpinned, silent,
unprotected, undiscarded, complete HTTP(S) tabs, preferring the oldest
`lastAccessed` value when Chrome supplies one. Before any autonomous discard, the
extension verifies the command is recent, the backend is still connected and
enabled, the tab origin and state still match, and available user protections
still permit the action. It then uses `chrome.tabs.discard()`, verifies
`discarded` state, and reports the result. Stale snapshots, pending commands,
changed last-accessed state, and lost extension connectivity fail closed.
Optimization cycles observe subsequent system samples to record whether pressure
improved. Action audit records include origin, tab ID, triggering CPU/RAM/
available-memory measurements, attempt status, outcome, and a non-sensitive
failure reason; no full URLs or page contents are stored.

The existing Streamlit **Automatic Application Discovery** page includes a
**Browser resource optimization** section for status, fresh tab counts, current
host pressure, history, thresholds, cooldown, action limits, dry-run, and
explicit enable/disable controls. Manual evaluations require confirmation.
Dashboard-managed protected origins are stored as origins only, excluded from
coordinator candidates, and rechecked by the extension before execution.
Successful history entries appear only after Chrome confirms the tab is
discarded; memory savings are not estimated.

The authenticated optimizer API is rooted at `/api/browser-optimizer`:
`GET /status`, `POST /settings` (`{"enabled": bool}`), `POST /snapshots`,
`GET /commands`, `POST /commands` to queue a `discard_tab`,
`POST /commands/results`, and `GET /history`. Autonomy adds `GET
/autonomous/status`, `POST /autonomous/settings`, and `POST
/autonomous/trigger`. Requests use the existing paired-extension bearer token
and loopback restrictions. Snapshot payloads are limited to 1,000 tabs and
256 KiB; only canonical origins are accepted, never full URLs. The additive
SQLite tables `browser_optimizer_control`, `browser_optimization_cycles`, and
`browser_optimization_events` store opt-in settings, cycle evaluations, and
action audit data.

Discovered websites are stored in the existing SQLite application registry as
external HTTP/HTTPS websites. They never receive process-monitoring or
automatic-recovery permissions. If authorized, the existing multi-application
monitor checks the site's origin no more often than every five minutes. These
are unauthenticated GET requests with a five-second timeout; redirects and
private/non-public network targets are blocked. No crawling or security
scanning is performed. Sites that require a logged-in session may appear
unavailable because the monitor does not use browser credentials.

Discovery can be paused or disabled from either the dashboard or extension.
Excluded origins remain in the audit history but are not rediscovered or
monitored until restored. The dashboard shows discovered origins and event
history; it never stores full browser URLs.

## Deploy the dashboard on Streamlit Community Cloud

1. Open the repository in Streamlit Community Cloud.
2. Select `shreya-lang/seniorDesignProject`.
3. Set the main file to `dashboard/app.py`.
4. Use `main` as the deployment branch.
5. Deploy.

The dashboard is a read-only operations view in the cloud. Local Flask metrics,
system monitoring, workload tests, and service restarts require the application
to run on a local host or server where the Python processes are available.

## Verification commands

Run the Python suite and the extension's Node.js tests from the repository root:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
node --test tests\browser_extension_tab_monitor.test.js
node --check browser_extension\background.js
.\.venv\Scripts\python.exe -c "import json; json.load(open(r'browser_extension\manifest.json', encoding='utf-8'))"
```

The Python suite uses temporary databases for migration and optimizer tests.
The extension tests use mocks; they do not replace manual testing in Chrome or
Edge.

## College demonstration workflow

1. Start Flask, the system monitor, and the Streamlit dashboard in separate
   terminals. Optionally start the local demo application on port 8502.
2. Load `browser_extension/` as an unpacked extension, generate a pairing code
   with the command above, and enter it in the extension popup.
3. Explicitly enable discovery in the dashboard and consent in the extension.
   Visit a public HTTP(S) site and verify that discovery records an origin, not
   its path or query string. Page measurements require a separate website
   authorization.
4. Open **Automatic Application Discovery** and review the **Browser resource
   optimization** section. Refresh tab state and add protections before any
   action. Enable browser optimization and autonomous optimization only when
   demonstrating those controls; leave dry-run on first and confirm a manual
   evaluation.
5. To demonstrate pressure handling without stressing the presentation
   computer or discarding live tabs, run the coordinator's simulated-pressure
   tests. For a live discard demonstration, use disposable inactive tabs,
   verify their origins and protections, disable dry-run only after review,
   and confirm the action in the dashboard.
6. Show the action history and distinguish verified discards from dry-run,
   attempted, and failed actions. Do not claim a measured memory saving:
   per-tab physical RAM is not available from this implementation.

## Known limitations

- Automated tests do not load a real browser extension or exercise a live Chrome
  profile. Pairing, consent prompts, optional permissions, and discard behavior
  need final manual verification in Chrome or Edge.
- Browser optimization is disabled by default and requires explicit extension
  and dashboard opt-ins. Dry-run is enabled by default; extension
  disconnection, stale tab state, and changed tab protections fail closed.
- The optimizer requests tab discard through the paired extension and never
  closes tabs or terminates Chrome. Discarding can free resources when Chrome
  later unloads a tab, but the platform does not measure per-tab physical RAM
  or report estimated savings as measured results.
- Browser metrics are scoped to one local browser profile and one paired
  extension. JavaScript heap and long-task measurements are not physical RAM
  or total browser CPU measurements.
- The current Streamlit runtime reports a deprecation warning for
  `use_container_width`; it still runs in the tested environment, but a future
  Streamlit upgrade may require replacing it with the newer `width` argument.
- Website discovery and health checks are origin-only and unauthenticated;
  sites requiring browser credentials may be unavailable to the backend.
- Application-specific anomaly models need at least 100 usable readings.
  Detection, RCA, and recovery outcomes depend on available telemetry and
  configured policy; a test or simulation report identifies incomplete stages.
