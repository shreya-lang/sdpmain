const API_BASE = "http://127.0.0.1:5000/api/discovery";

const consentStatus = document.getElementById("consent-status");
const backendStatus = document.getElementById("backend-status");
const lastResult = document.getElementById("last-result");
const openTabsResult = document.getElementById("open-tabs-result");
const pageMetricsStatus = document.getElementById("page-metrics-status");
const lastPageMetricsResult = document.getElementById("last-page-metrics-result");
const enablePageMetricsButton = document.getElementById("enable-page-metrics");
const disablePageMetricsButton = document.getElementById("disable-page-metrics");
const browserOptimizerStatus = document.getElementById("browser-optimizer-status");
const browserOptimizerHistory = document.getElementById("browser-optimizer-history");
const toggleBrowserOptimizerButton = document.getElementById("toggle-browser-optimizer");
const autonomousOptimizerEnabledInput = document.getElementById("autonomous-optimizer-enabled");
const optimizerDryRunInput = document.getElementById("optimizer-dry-run");
const optimizerCpuThresholdInput = document.getElementById("optimizer-cpu-threshold");
const optimizerMemoryThresholdInput = document.getElementById("optimizer-memory-threshold");
const optimizerConsecutiveSamplesInput = document.getElementById("optimizer-consecutive-samples");
const optimizerCooldownSecondsInput = document.getElementById("optimizer-cooldown-seconds");
const optimizerMaxActionsInput = document.getElementById("optimizer-max-actions");
const saveAutonomousSettingsButton = document.getElementById("save-autonomous-settings");
const triggerAutonomousOptimizationButton = document.getElementById("trigger-autonomous-optimization");
const autonomousOptimizerStatus = document.getElementById("autonomous-optimizer-status");
const scanOpenTabsButton = document.getElementById("scan-open-tabs");
const tabMonitorPermission = document.getElementById("tab-monitor-permission");
const tabMonitorList = document.getElementById("tab-monitor-list");
const tabMonitorMessage = document.getElementById("tab-monitor-message");
const tabMonitoringEnabledInput = document.getElementById("tab-monitoring-enabled");
const refreshTabMonitorButton = document.getElementById("refresh-tab-monitor");
const discardEligibleTabsButton = document.getElementById("discard-eligible-tabs");
const clearTabProtectionsButton = document.getElementById("clear-tab-protections");
const pairingCode = document.getElementById("pairing-code");
const message = document.getElementById("message");
let availablePageMetricOrigins = [];
let currentTabMonitorState = null;
let browserOptimizerEnabled = false;
let autonomousOptimizerEnabled = false;
let autonomousDryRun = true;

function formatLastAccessed(value) {
  if (!Number.isFinite(value)) {
    return "Unavailable";
  }
  return new Date(value).toLocaleString();
}

function createProtectionButton(label, action) {
  const button = document.createElement("button");
  button.className = "tab-protection";
  button.textContent = label;
  button.addEventListener("click", action);
  return button;
}

async function queueBrowserDiscard(tab) {
  if (!window.confirm(`Queue a discard command for inactive tab ${tab.tabId} at ${tab.origin}?`)) {
    return;
  }
  tabMonitorMessage.textContent = "";
  try {
    const result = await chrome.runtime.sendMessage({
      type: "SDP_QUEUE_BROWSER_DISCARD",
      tabId: tab.tabId,
      origin: tab.origin,
    });
    if (!result?.ok) {
      throw new Error(result?.error || "Could not queue browser operation.");
    }
    tabMonitorMessage.textContent =
      `Discard command ${result.command_id} queued and sent to the extension worker.`;
    await loadTabMonitorState(true);
    await refreshBrowserOptimizerStatus();
  } catch (error) {
    tabMonitorMessage.textContent =
      error instanceof Error ? error.message : "Could not queue browser operation.";
  }
}

function renderTabMonitor(state) {
  currentTabMonitorState = state;
  const tabs = Array.isArray(state.tabs) ? state.tabs : [];
  const protectedTabIds = new Set(state.protectedTabIds || []);
  const protectedOrigins = new Set(state.protectedOrigins || []);
  const eligibleCount = tabs.filter((tab) => tab.eligibleToDiscard).length;
  const hasProtections = protectedTabIds.size > 0 || protectedOrigins.size > 0;

  tabMonitoringEnabledInput.checked = state.monitoringEnabled === true;
  tabMonitorPermission.textContent = state.permissionGranted
    ? `Tab access granted · ${tabs.length} HTTP(S) tab(s) recorded locally`
    : "Grant optional tab access to collect current tab state.";
  discardEligibleTabsButton.disabled =
    !state.permissionGranted || eligibleCount === 0;
  clearTabProtectionsButton.disabled = !hasProtections;
  tabMonitorList.replaceChildren();

  if (!tabs.length) {
    const empty = document.createElement("p");
    empty.className = "hint";
    empty.textContent = state.permissionGranted
      ? "No HTTP(S) tabs were found."
      : "Refresh and grant optional tab access to view HTTP(S) tab state.";
    tabMonitorList.append(empty);
    return;
  }

  for (const tab of tabs) {
    const row = document.createElement("div");
    row.className = "tab-monitor-row";
    const details = document.createElement("div");
    details.className = "tab-monitor-details";
    const origin = document.createElement("strong");
    origin.textContent = tab.origin;
    const status = document.createElement("span");
    status.textContent = [
      `Tab ${tab.tabId}`,
      tab.active ? "Active" : "Inactive",
      tab.pinned ? "Pinned" : "Unpinned",
      tab.audible ? "Audible" : "Silent",
      tab.discarded ? "Discarded" : `Status: ${tab.status}`,
      `Last accessed: ${formatLastAccessed(tab.lastAccessed)}`,
      tab.protectedByTabId ? "Protected tab" : "",
      tab.protectedByOrigin ? "Protected site" : "",
      tab.eligibleToDiscard ? "Eligible to discard" : "",
    ].filter(Boolean).join(" · ");
    details.append(origin, status);
    row.append(details);
    row.append(createProtectionButton(
      protectedTabIds.has(tab.tabId) ? "Unprotect tab" : "Protect tab",
      () => setTabProtection(
        { tabId: tab.tabId },
        !protectedTabIds.has(tab.tabId),
      ),
    ));
    row.append(createProtectionButton(
      protectedOrigins.has(tab.origin) ? "Unprotect site" : "Protect site",
      () => setTabProtection(
        { origin: tab.origin },
        !protectedOrigins.has(tab.origin),
      ),
    ));
    if (browserOptimizerEnabled && tab.eligibleToDiscard) {
      row.append(createProtectionButton(
        "Queue discard",
        () => void queueBrowserDiscard(tab),
      ));
    }
    tabMonitorList.append(row);
  }
}

async function loadTabMonitorState(refresh = false) {
  const result = await chrome.runtime.sendMessage({
    type: "SDP_GET_TAB_MONITOR_STATE",
    refresh,
  });
  if (!result?.ok) {
    throw new Error(result?.error || "Could not read Chrome tab state.");
  }
  renderTabMonitor(result);
  return result;
}

async function setTabProtection(target, shouldProtect) {
  tabMonitorMessage.textContent = "";
  try {
    const result = await chrome.runtime.sendMessage({
      type: "SDP_SET_TAB_PROTECTION",
      ...target,
      protected: shouldProtect,
    });
    if (!result?.ok) {
      throw new Error(result?.error || "Could not update tab protection.");
    }
    renderTabMonitor(result);
  } catch (error) {
    tabMonitorMessage.textContent =
      error instanceof Error ? error.message : "Could not update tab protection.";
  }
}

async function setTabMonitoring(enabled) {
  tabMonitorMessage.textContent = "";
  try {
    if (enabled) {
      const granted = await chrome.permissions.request({
        permissions: ["tabs"],
      });
      if (!granted) {
        tabMonitoringEnabledInput.checked = false;
        tabMonitorMessage.textContent =
          "Tab access was not granted; periodic monitoring remains disabled.";
        return;
      }
    }
    const result = await chrome.runtime.sendMessage({
      type: "SDP_SET_TAB_MONITORING",
      enabled,
    });
    if (!result?.ok) {
      throw new Error(result?.error || "Could not update tab monitoring.");
    }
    renderTabMonitor(result);
    tabMonitorMessage.textContent = enabled
      ? "Periodic tab-state monitoring enabled."
      : "Periodic tab-state monitoring disabled.";
  } catch (error) {
    tabMonitoringEnabledInput.checked = !enabled;
    tabMonitorMessage.textContent =
      error instanceof Error ? error.message : "Could not update tab monitoring.";
  }
}
async function getBackendStatus(token) {
  const response = await fetch(`${API_BASE}/status`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!response.ok) {
    let result;
    try {
      result = await response.json();
    } catch {
      if (response.status === 404) {
        throw new Error(
          "This Flask service has no browser-discovery API. Run the sdpmain Flask service on port 5000.",
        );
      }
      throw new Error(`Backend returned HTTP ${response.status}.`);
    }
    throw new Error(result.error || `Backend returned HTTP ${response.status}.`);
  }
  return response.json();
}

async function optimizerApiRequest(token, path, options = {}) {
  const response = await fetch(`http://127.0.0.1:5000/api/browser-optimizer${path}`, {
    ...options,
    headers: {
      Authorization: `Bearer ${token}`,
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...options.headers,
    },
  });
  let result;
  try {
    result = await response.json();
  } catch {
    throw new Error(`Optimizer backend returned HTTP ${response.status}.`);
  }
  if (!response.ok) {
    throw new Error(result.error || `Optimizer backend returned HTTP ${response.status}.`);
  }
  return result;
}

function renderAutonomousOptimizerStatus(status) {
  autonomousOptimizerEnabled = status.enabled === true;
  autonomousDryRun = status.dry_run !== false;
  autonomousOptimizerEnabledInput.checked = autonomousOptimizerEnabled;
  optimizerDryRunInput.checked = autonomousDryRun;
  optimizerCpuThresholdInput.value = status.cpu_threshold;
  optimizerMemoryThresholdInput.value = status.memory_threshold;
  optimizerConsecutiveSamplesInput.value = status.consecutive_samples;
  optimizerCooldownSecondsInput.value = status.cooldown_seconds;
  optimizerMaxActionsInput.value = status.max_actions_per_cycle;

  const controlsDisabled = !browserOptimizerEnabled;
  for (const input of [
    autonomousOptimizerEnabledInput,
    optimizerDryRunInput,
    optimizerCpuThresholdInput,
    optimizerMemoryThresholdInput,
    optimizerConsecutiveSamplesInput,
    optimizerCooldownSecondsInput,
    optimizerMaxActionsInput,
  ]) {
    input.disabled = controlsDisabled;
  }
  saveAutonomousSettingsButton.disabled = controlsDisabled;
  triggerAutonomousOptimizationButton.disabled =
    controlsDisabled || !autonomousOptimizerEnabled || !status.extension_connected;

  const connection = status.extension_connected
    ? "extension connected"
    : "extension disconnected · no actions will be queued";
  const lastCycle = status.last_cycle
    ? ` · last cycle: ${status.last_cycle.status}${
      status.last_cycle.evaluation_result
        ? ` · pressure ${status.last_cycle.evaluation_result}`
        : ""
    }`
    : "";
  autonomousOptimizerStatus.textContent =
    `${autonomousOptimizerEnabled ? "Enabled" : "Disabled"} · ${
      optimizerDryRunInput.checked ? "dry run" : "discard actions enabled"
    } · ${connection}${lastCycle}`;
}

async function refreshBrowserOptimizerStatus(token) {
  if (!token) {
    browserOptimizerEnabled = false;
    browserOptimizerStatus.textContent = "Pair the extension to connect optimizer.";
    toggleBrowserOptimizerButton.textContent = "Enable browser optimization";
    toggleBrowserOptimizerButton.disabled = true;
    browserOptimizerHistory.textContent = "No optimization actions recorded.";
    autonomousOptimizerEnabled = false;
    autonomousOptimizerEnabledInput.checked = false;
    optimizerDryRunInput.checked = true;
    for (const input of [
      autonomousOptimizerEnabledInput,
      optimizerDryRunInput,
      optimizerCpuThresholdInput,
      optimizerMemoryThresholdInput,
      optimizerConsecutiveSamplesInput,
      optimizerCooldownSecondsInput,
      optimizerMaxActionsInput,
    ]) {
      input.disabled = true;
    }
    saveAutonomousSettingsButton.disabled = true;
    triggerAutonomousOptimizationButton.disabled = true;
    autonomousOptimizerStatus.textContent = "Pair the extension to configure autonomy.";
    if (currentTabMonitorState) {
      renderTabMonitor(currentTabMonitorState);
    }
    return;
  }
  try {
    const result = await optimizerApiRequest(token, "/status");
    if (result.enabled === true) {
      await optimizerApiRequest(token, "/settings", {
        method: "POST",
        body: JSON.stringify({ enabled: true }),
      });
    }
    browserOptimizerEnabled = result.enabled === true;
    browserOptimizerStatus.textContent = browserOptimizerEnabled
      ? `Enabled · ${result.snapshot_tab_count} tab snapshot(s) · ${result.pending_command_count} pending command(s)`
      : "Disabled";
    toggleBrowserOptimizerButton.textContent = browserOptimizerEnabled
      ? "Disable browser optimization"
      : "Enable browser optimization";
    toggleBrowserOptimizerButton.disabled = false;
    const recent = Array.isArray(result.recent_actions) ? result.recent_actions : [];
    browserOptimizerHistory.textContent = recent.length
      ? `Latest action: ${recent[0].result_code} · ${recent[0].origin} · ${new Date(recent[0].executed_at).toLocaleString()}`
      : "No optimization actions recorded.";
    renderAutonomousOptimizerStatus(
      await optimizerApiRequest(token, "/autonomous/status"),
    );
    if (currentTabMonitorState) {
      renderTabMonitor(currentTabMonitorState);
    }
  } catch (error) {
    browserOptimizerEnabled = false;
    browserOptimizerStatus.textContent =
      error instanceof Error ? error.message : "Optimizer status unavailable.";
    toggleBrowserOptimizerButton.disabled = true;
    browserOptimizerHistory.textContent = "Action history unavailable.";
    for (const input of [
      autonomousOptimizerEnabledInput,
      optimizerDryRunInput,
      optimizerCpuThresholdInput,
      optimizerMemoryThresholdInput,
      optimizerConsecutiveSamplesInput,
      optimizerCooldownSecondsInput,
      optimizerMaxActionsInput,
    ]) {
      input.disabled = true;
    }
    saveAutonomousSettingsButton.disabled = true;
    triggerAutonomousOptimizationButton.disabled = true;
    autonomousOptimizerStatus.textContent = "Autonomous optimizer status unavailable.";
    if (currentTabMonitorState) {
      renderTabMonitor(currentTabMonitorState);
    }
  }
}

async function refreshStatus() {
  const {
    consent,
    token,
    lastDiscoveryStatus,
    lastOpenTabsScan,
    pageMetricsEnabled,
    pageMetricsOrigins = [],
    lastPageMetricsStatus,
  } = await chrome.storage.local.get([
    "consent",
    "token",
    "lastDiscoveryStatus",
    "lastOpenTabsScan",
    "pageMetricsEnabled",
    "pageMetricsOrigins",
    "lastPageMetricsStatus",
  ]);
  consentStatus.textContent = consent || "disabled";
  lastResult.textContent = lastDiscoveryStatus || "—";
  openTabsResult.textContent = lastOpenTabsScan || "Not scanned";
  lastPageMetricsResult.textContent = lastPageMetricsStatus || "—";
  pageMetricsStatus.textContent = pageMetricsEnabled
    ? `Enabled for ${pageMetricsOrigins.length} website(s)`
    : "Disabled";
  disablePageMetricsButton.disabled = !pageMetricsEnabled;
  if (!token) {
    backendStatus.textContent = "Not paired";
    enablePageMetricsButton.disabled = true;
    scanOpenTabsButton.disabled = true;
    await refreshBrowserOptimizerStatus(null);
    return;
  }
  try {
    const status = await getBackendStatus(token);
    backendStatus.textContent =
      status.mode === "enabled" ? "Connected · discovery enabled" :
      status.mode === "paused" ? "Connected · discovery paused" :
      "Connected · discovery disabled";
    scanOpenTabsButton.disabled =
      consent !== "enabled" || status.mode !== "enabled";
    await refreshBrowserOptimizerStatus(token);
    const response = await fetch(`${API_BASE}/applications`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const result = await response.json();
    if (!response.ok) {
      throw new Error(result.error || `Backend returned HTTP ${response.status}.`);
    }
    availablePageMetricOrigins = (result.applications || [])
      .filter((application) =>
        ["registered", "existing"].includes(application.registration_status) &&
        application.monitoring_status === "enabled" &&
        !application.user_excluded &&
        typeof application.origin === "string")
      .map((application) => application.origin);
    enablePageMetricsButton.disabled =
      consent !== "enabled" || availablePageMetricOrigins.length === 0;
  } catch (error) {
    const errorMessage =
      error instanceof Error ? error.message : "Backend status check failed.";
    backendStatus.textContent =
      errorMessage === "Browser extension is not paired."
        ? "Not paired"
        : errorMessage.includes("no browser-discovery API")
          ? "Wrong Flask service"
          : "Not connected";
    availablePageMetricOrigins = [];
    enablePageMetricsButton.disabled = true;
    scanOpenTabsButton.disabled = true;
    message.textContent = errorMessage;
  }
}

async function setConsent(value) {
  await chrome.storage.local.set({ consent: value });
  if (value !== "enabled") {
    const result = await chrome.runtime.sendMessage({
      type: "SDP_DISABLE_PAGE_METRICS",
    });
    if (!result?.ok) {
      message.textContent = result?.error || "Could not disable page metrics.";
      return;
    }
  }
  message.textContent =
    value === "enabled" ? "Browser discovery enabled for this extension." :
    value === "paused" ? "Browser discovery paused." :
    "Browser discovery disabled.";
  await refreshStatus();
}

document.getElementById("enable").addEventListener("click", () => setConsent("enabled"));
document.getElementById("pause").addEventListener("click", () => setConsent("paused"));
document.getElementById("disable").addEventListener("click", () => setConsent("disabled"));

scanOpenTabsButton.addEventListener("click", async () => {
  message.textContent = "";
  try {
    const granted = await chrome.permissions.request({
      permissions: ["tabs"],
    });
    if (!granted) {
      message.textContent = "Tab access was not granted; no open tabs were scanned.";
      return;
    }
    const result = await chrome.runtime.sendMessage({
      type: "SDP_SCAN_OPEN_TABS",
    });
    if (!result?.ok) {
      throw new Error(result?.error || "Could not scan open tabs.");
    }
    message.textContent =
      `Scanned ${result.tabCount} open HTTP(S) tab(s) across ` +
      `${result.websiteCount} website(s).` +
      (result.skippedPrivate
        ? ` Skipped ${result.skippedPrivate} local/private site(s).`
        : "");
    await refreshStatus();
  } catch (error) {
    message.textContent =
      error instanceof Error ? error.message : "Could not scan open tabs.";
  }
});

enablePageMetricsButton.addEventListener("click", async () => {
  message.textContent = "";
  if (!availablePageMetricOrigins.length) {
    message.textContent = "No registered, monitored websites are available.";
    return;
  }
  try {
    const origins = [...new Set(availablePageMetricOrigins)];
    const granted = await chrome.permissions.request({
      origins: origins.map((origin) => `${origin}/*`),
    });
    if (!granted) {
      message.textContent = "Website access was not granted; no page metrics were enabled.";
      return;
    }
    const result = await chrome.runtime.sendMessage({
      type: "SDP_ENABLE_PAGE_METRICS",
      origins,
    });
    if (!result?.ok) {
      throw new Error(result?.error || "Could not enable page metrics.");
    }
    const reloadHint = result.failures.length
      ? ` ${result.failures.length} open tab(s) could not be attached; reload them to start measurements.`
      : "";
    message.textContent =
      `Page measurements enabled for ${result.enabledOrigins} website(s).` +
      reloadHint;
    await refreshStatus();
  } catch (error) {
    message.textContent =
      error instanceof Error ? error.message : "Could not enable page metrics.";
  }
});

disablePageMetricsButton.addEventListener("click", async () => {
  message.textContent = "";
  try {
    const result = await chrome.runtime.sendMessage({
      type: "SDP_DISABLE_PAGE_METRICS",
    });
    if (!result?.ok) {
      throw new Error(result?.error || "Could not disable page metrics.");
    }
    message.textContent =
      "Page measurements disabled and website permissions removed.";
    await refreshStatus();
  } catch (error) {
    message.textContent =
      error instanceof Error ? error.message : "Could not disable page metrics.";
  }
});

toggleBrowserOptimizerButton.addEventListener("click", async () => {
  const enabled = !browserOptimizerEnabled;
  message.textContent = "";
  toggleBrowserOptimizerButton.disabled = true;
  try {
    if (enabled) {
      const granted = await chrome.permissions.request({
        permissions: ["tabs"],
      });
      if (!granted) {
        throw new Error("Tab access was not granted; browser optimization remains disabled.");
      }
    }
    const result = await chrome.runtime.sendMessage({
      type: "SDP_SET_BROWSER_OPTIMIZER",
      enabled,
    });
    if (!result?.ok) {
      throw new Error(result?.error || "Could not update browser optimization.");
    }
    message.textContent = enabled
      ? "Browser optimization enabled. No operation runs without your command."
      : "Browser optimization disabled.";
    await refreshStatus();
  } catch (error) {
    message.textContent =
      error instanceof Error ? error.message : "Could not update browser optimization.";
    toggleBrowserOptimizerButton.disabled = false;
  }
});

saveAutonomousSettingsButton.addEventListener("click", async () => {
  const enabled = autonomousOptimizerEnabledInput.checked;
  const dryRun = optimizerDryRunInput.checked;
  if (
    enabled &&
    !dryRun &&
    (!autonomousOptimizerEnabled || autonomousDryRun) &&
    !window.confirm(
      "Autonomous optimization may discard eligible inactive tabs under sustained CPU or memory pressure. Continue with dry-run disabled?",
    )
  ) {
    optimizerDryRunInput.checked = true;
    return;
  }
  message.textContent = "";
  saveAutonomousSettingsButton.disabled = true;
  try {
    const { token } = await chrome.storage.local.get("token");
    if (!token) {
      throw new Error("Pair the extension before changing autonomous settings.");
    }
    await optimizerApiRequest(token, "/autonomous/settings", {
      method: "POST",
      body: JSON.stringify({
        enabled,
        dry_run: dryRun,
        cpu_threshold: Number(optimizerCpuThresholdInput.value),
        memory_threshold: Number(optimizerMemoryThresholdInput.value),
        consecutive_samples: Number(optimizerConsecutiveSamplesInput.value),
        cooldown_seconds: Number(optimizerCooldownSecondsInput.value),
        max_actions_per_cycle: Number(optimizerMaxActionsInput.value),
      }),
    });
    message.textContent = "Autonomous optimization settings saved.";
    await refreshStatus();
  } catch (error) {
    message.textContent =
      error instanceof Error ? error.message : "Could not save autonomous settings.";
    saveAutonomousSettingsButton.disabled = false;
  }
});

triggerAutonomousOptimizationButton.addEventListener("click", async () => {
  if (!window.confirm(
    autonomousDryRun
      ? "Run one immediate optimization evaluation in dry-run mode?"
      : "Run one immediate optimization cycle? Eligible inactive tabs may be discarded.",
  )) {
    return;
  }
  message.textContent = "";
  triggerAutonomousOptimizationButton.disabled = true;
  try {
    const { token } = await chrome.storage.local.get("token");
    if (!token) {
      throw new Error("Pair the extension before requesting optimization.");
    }
    await optimizerApiRequest(token, "/autonomous/trigger", {
      method: "POST",
      body: JSON.stringify({}),
    });
    message.textContent = "Manual optimization evaluation requested.";
    await refreshStatus();
  } catch (error) {
    message.textContent =
      error instanceof Error ? error.message : "Could not request optimization.";
    triggerAutonomousOptimizationButton.disabled = false;
  }
});

refreshTabMonitorButton.addEventListener("click", async () => {
  tabMonitorMessage.textContent = "";
  try {
    const granted = await chrome.permissions.request({
      permissions: ["tabs"],
    });
    if (!granted) {
      tabMonitorMessage.textContent =
        "Tab access was not granted; no tab state was collected.";
      return;
    }
    await loadTabMonitorState(true);
  } catch (error) {
    tabMonitorMessage.textContent =
      error instanceof Error ? error.message : "Could not collect tab state.";
  }
});

tabMonitoringEnabledInput.addEventListener("change", () => {
  void setTabMonitoring(tabMonitoringEnabledInput.checked);
});

discardEligibleTabsButton.addEventListener("click", async () => {
  const eligibleCount = currentTabMonitorState?.tabs?.filter(
    (tab) => tab.eligibleToDiscard,
  ).length || 0;
  if (!eligibleCount || !window.confirm(
    `Discard up to ${eligibleCount} eligible inactive tab(s)? Protected tabs and sites will not be discarded.`,
  )) {
    return;
  }
  tabMonitorMessage.textContent = "";
  discardEligibleTabsButton.disabled = true;
  try {
    const result = await chrome.runtime.sendMessage({
      type: "SDP_DISCARD_ELIGIBLE_TABS",
    });
    if (!result?.ok) {
      throw new Error(result?.error || "Could not discard eligible tabs.");
    }
    renderTabMonitor(result);
    const outcomes = [`Discarded ${result.discardedCount} tab(s)`];
    if (result.alreadyDiscardedCount) {
      outcomes.push(`${result.alreadyDiscardedCount} already discarded`);
    }
    if (result.changedStateCount) {
      outcomes.push(`${result.changedStateCount} changed state before discard`);
    }
    if (result.unverifiedCount) {
      outcomes.push(`${result.unverifiedCount} could not be verified`);
    }
    tabMonitorMessage.textContent = outcomes.join("; ") + ".";
  } catch (error) {
    tabMonitorMessage.textContent =
      error instanceof Error ? error.message : "Could not discard eligible tabs.";
  }
});

clearTabProtectionsButton.addEventListener("click", async () => {
  if (!window.confirm("Remove all protected tab IDs and website origins?")) {
    return;
  }
  tabMonitorMessage.textContent = "";
  try {
    const result = await chrome.runtime.sendMessage({
      type: "SDP_CLEAR_TAB_PROTECTIONS",
    });
    if (!result?.ok) {
      throw new Error(result?.error || "Could not clear tab protections.");
    }
    renderTabMonitor(result);
    tabMonitorMessage.textContent = "All tab and website protections were cleared.";
  } catch (error) {
    tabMonitorMessage.textContent =
      error instanceof Error ? error.message : "Could not clear tab protections.";
  }
});

document.getElementById("pair").addEventListener("click", async () => {
  message.textContent = "";
  const code = pairingCode.value.trim();
  if (!code) {
    message.textContent = "Enter the one-time pairing code.";
    return;
  }
  try {
    const response = await fetch(`${API_BASE}/pair`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code }),
    });
    const result = await response.json();
    if (!response.ok || !result.token) {
      throw new Error(result.error || "Pairing failed.");
    }
    await chrome.storage.local.set({ token: result.token });
    pairingCode.value = "";
    message.textContent = "Extension paired with the local SDP backend.";
    await refreshStatus();
  } catch (error) {
    message.textContent = error.message || "Could not reach the local backend.";
  }
});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (
    areaName === "local" &&
    (changes.tabMonitorSnapshot || changes.tabMonitorLastUpdated)
  ) {
    void loadTabMonitorState().catch(() => {
      tabMonitorMessage.textContent = "Could not refresh the saved tab state.";
    });
  }
});

void refreshStatus();
setInterval(() => {
  void refreshStatus();
}, 30_000);
void loadTabMonitorState().catch(() => {
  tabMonitorMessage.textContent = "Could not read the saved tab state.";
});
