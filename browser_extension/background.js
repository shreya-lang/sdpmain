const API_BASE = "http://127.0.0.1:5000/api/discovery";
const OPTIMIZER_API = "http://127.0.0.1:5000/api/browser-optimizer";
const DISCOVERY_COOLDOWN_MS = 60_000;
const MAX_RECENT_ORIGINS = 200;
const MAX_OPEN_TABS = 1000;
const MAX_OPTIMIZER_COMMAND_AGE_MS = 120_000;
const PAGE_METRICS_SCRIPT_ID = "sdp-page-metrics";
const TAB_MONITOR_ALARM = "sdp-tab-monitor";
const TAB_MONITOR_INTERVAL_MINUTES = 1;
const OPTIMIZER_ALARM = "sdp-browser-optimizer";
const OPTIMIZER_INTERVAL_MINUTES = 1;
const TAB_MONITOR_SNAPSHOT_KEY = "tabMonitorSnapshot";
const TAB_MONITORING_ENABLED_KEY = "tabMonitoringEnabled";
const PROTECTED_TAB_IDS_KEY = "protectedTabIds";
const PROTECTED_ORIGINS_KEY = "protectedOrigins";

function tabOrigin(urlString) {
  if (typeof urlString !== "string") {
    return null;
  }
  try {
    const pageUrl = new URL(urlString);
    if (
      !["http:", "https:"].includes(pageUrl.protocol) ||
      pageUrl.username ||
      pageUrl.password ||
      !pageUrl.hostname
    ) {
      return null;
    }
    const hostname = pageUrl.hostname.toLowerCase();
    if (
      hostname === "chromewebstore.google.com" ||
      (hostname === "chrome.google.com" &&
        pageUrl.pathname.toLowerCase().startsWith("/webstore"))
    ) {
      return null;
    }
    return pageUrl.origin;
  } catch {
    return null;
  }
}

function tabState(tab, protectedTabIds, protectedOrigins, collectedAt) {
  const origin = tabOrigin(tab.url);
  const protectedByTabId =
    Number.isInteger(tab.id) && protectedTabIds.includes(tab.id);
  const protectedByOrigin =
    origin !== null && protectedOrigins.includes(origin);
  const state = {
    tabId: Number.isInteger(tab.id) ? tab.id : null,
    origin,
    active: tab.active === true,
    pinned: tab.pinned === true,
    audible: tab.audible === true,
    discarded: tab.discarded === true,
    status: ["loading", "complete"].includes(tab.status)
      ? tab.status
      : "unknown",
    lastAccessed: Number.isFinite(tab.lastAccessed) ? tab.lastAccessed : null,
    protectedByTabId,
    protectedByOrigin,
    collectedAt,
  };
  state.eligibleToDiscard = Boolean(
    state.tabId !== null &&
      state.origin &&
      !state.active &&
      !state.pinned &&
      !state.audible &&
      !state.discarded &&
      state.status === "complete" &&
      !state.protectedByTabId &&
      !state.protectedByOrigin,
  );
  return state;
}

function normalizedProtection(values, normalizer) {
  if (!Array.isArray(values)) {
    return [];
  }
  return [...new Set(values.map(normalizer).filter((value) => value !== null))];
}

function normalizeProtectedTabId(value) {
  return Number.isInteger(value) && value >= 0 ? value : null;
}

async function tabPermissionsGranted() {
  return chrome.permissions.contains({ permissions: ["tabs"] });
}

async function collectTabMonitorState() {
  if (!(await tabPermissionsGranted())) {
    const stored = await chrome.storage.local.get([
      TAB_MONITORING_ENABLED_KEY,
      PROTECTED_TAB_IDS_KEY,
      PROTECTED_ORIGINS_KEY,
    ]);
    return {
      permissionGranted: false,
      tabs: [],
      updatedAt: null,
      monitoringEnabled: stored[TAB_MONITORING_ENABLED_KEY] === true,
      protectedTabIds: stored[PROTECTED_TAB_IDS_KEY] || [],
      protectedOrigins: stored[PROTECTED_ORIGINS_KEY] || [],
    };
  }

  const [tabs, stored] = await Promise.all([
    chrome.tabs.query({}),
    chrome.storage.local.get([
      TAB_MONITORING_ENABLED_KEY,
      PROTECTED_TAB_IDS_KEY,
      PROTECTED_ORIGINS_KEY,
    ]),
  ]);
  const protectedTabIds = normalizedProtection(
    stored[PROTECTED_TAB_IDS_KEY],
    normalizeProtectedTabId,
  );
  const protectedOrigins = normalizedProtection(
    stored[PROTECTED_ORIGINS_KEY],
    tabOrigin,
  );
  const collectedAt = Date.now();
  const tabStates = tabs
    .map((tab) => tabState(tab, protectedTabIds, protectedOrigins, collectedAt))
    .filter((state) => state.origin !== null);
  await chrome.storage.local.set({
    [TAB_MONITOR_SNAPSHOT_KEY]: tabStates,
    tabMonitorLastUpdated: collectedAt,
  });
  return {
    permissionGranted: true,
    tabs: tabStates,
    updatedAt: collectedAt,
    monitoringEnabled: stored[TAB_MONITORING_ENABLED_KEY] === true,
    protectedTabIds,
    protectedOrigins,
  };
}

async function setTabProtection(message) {
  const { protected: shouldProtect } = message;
  if (typeof shouldProtect !== "boolean") {
    throw new Error("Protection setting must be enabled or disabled.");
  }

  const stored = await chrome.storage.local.get([
    PROTECTED_TAB_IDS_KEY,
    PROTECTED_ORIGINS_KEY,
  ]);
  const protectedTabIds = new Set(
    normalizedProtection(
      stored[PROTECTED_TAB_IDS_KEY],
      normalizeProtectedTabId,
    ),
  );
  const protectedOrigins = new Set(
    normalizedProtection(stored[PROTECTED_ORIGINS_KEY], tabOrigin),
  );

  if (message.tabId !== undefined) {
    const tabId = normalizeProtectedTabId(message.tabId);
    if (tabId === null) {
      throw new Error("A valid tab ID is required.");
    }
    if (shouldProtect) {
      protectedTabIds.add(tabId);
    } else {
      protectedTabIds.delete(tabId);
    }
  } else if (message.origin !== undefined) {
    const origin = normalizeWebsiteOrigin(message.origin);
    if (!origin) {
      throw new Error("A valid website origin is required.");
    }
    if (shouldProtect) {
      protectedOrigins.add(origin);
    } else {
      protectedOrigins.delete(origin);
    }
  } else {
    throw new Error("A tab ID or website origin is required.");
  }

  await chrome.storage.local.set({
    [PROTECTED_TAB_IDS_KEY]: [...protectedTabIds],
    [PROTECTED_ORIGINS_KEY]: [...protectedOrigins],
  });
  return collectTabMonitorState();
}

async function clearTabProtections() {
  await chrome.storage.local.set({
    [PROTECTED_TAB_IDS_KEY]: [],
    [PROTECTED_ORIGINS_KEY]: [],
  });
  return collectTabMonitorState();
}

async function setTabMonitoringEnabled(enabled) {
  if (typeof enabled !== "boolean") {
    throw new Error("Tab monitoring must be enabled or disabled.");
  }
  if (enabled && !(await tabPermissionsGranted())) {
    throw new Error("Grant optional tab access before enabling tab monitoring.");
  }
  await chrome.storage.local.set({
    [TAB_MONITORING_ENABLED_KEY]: enabled,
  });
  await ensureTabMonitorAlarm();
  if (!enabled) {
    return getTabMonitorState(false);
  }
  try {
    return await collectTabMonitorState();
  } catch (error) {
    await chrome.storage.local.set({
      [TAB_MONITORING_ENABLED_KEY]: false,
    });
    throw error;
  }
}

async function discardEligibleTabs() {
  if (!(await tabPermissionsGranted())) {
    throw new Error("Grant optional tab access before managing tab state.");
  }

  const initialState = await collectTabMonitorState();
  const candidates = initialState.tabs.filter(
    (tab) => tab.eligibleToDiscard,
  );
  let discardedCount = 0;
  let alreadyDiscardedCount = 0;
  let changedStateCount = 0;
  let unverifiedCount = 0;

  for (const candidate of candidates) {
    try {
      const stored = await chrome.storage.local.get([
        PROTECTED_TAB_IDS_KEY,
        PROTECTED_ORIGINS_KEY,
      ]);
      const protectedTabIds = normalizedProtection(
        stored[PROTECTED_TAB_IDS_KEY],
        normalizeProtectedTabId,
      );
      const protectedOrigins = normalizedProtection(
        stored[PROTECTED_ORIGINS_KEY],
        tabOrigin,
      );
      const currentTab = await chrome.tabs.get(candidate.tabId);
      const currentState = tabState(
        currentTab,
        protectedTabIds,
        protectedOrigins,
        Date.now(),
      );
      if (!currentState.eligibleToDiscard) {
        if (currentState.discarded) {
          alreadyDiscardedCount += 1;
        } else {
          changedStateCount += 1;
        }
        continue;
      }

      await chrome.tabs.discard(currentState.tabId);
      const discardedTab = await chrome.tabs.get(currentState.tabId);
      if (discardedTab.discarded === true) {
        discardedCount += 1;
      } else {
        unverifiedCount += 1;
      }
    } catch {
      try {
        const latestTab = await chrome.tabs.get(candidate.tabId);
        if (latestTab.discarded === true) {
          alreadyDiscardedCount += 1;
        } else {
          unverifiedCount += 1;
        }
      } catch {
        unverifiedCount += 1;
      }
      console.warn("SDP could not safely discard a browser tab.");
    }
  }

  const finalState = await collectTabMonitorState();
  const skippedCount =
    alreadyDiscardedCount + changedStateCount + unverifiedCount;
  return {
    ...finalState,
    candidateCount: candidates.length,
    discardedCount,
    skippedCount,
    alreadyDiscardedCount,
    changedStateCount,
    unverifiedCount,
  };
}

async function ensureTabMonitorAlarm() {
  const { [TAB_MONITORING_ENABLED_KEY]: monitoringEnabled } =
    await chrome.storage.local.get(TAB_MONITORING_ENABLED_KEY);
  if (monitoringEnabled !== true) {
    await chrome.alarms.clear(TAB_MONITOR_ALARM);
    return;
  }
  const existing = await chrome.alarms.get(TAB_MONITOR_ALARM);
  if (!existing) {
    await chrome.alarms.create(TAB_MONITOR_ALARM, {
      periodInMinutes: TAB_MONITOR_INTERVAL_MINUTES,
    });
  }
}

function isExtensionUiSender(sender) {
  const extensionRoot = chrome.runtime.getURL("/");
  return Boolean(
    sender?.id === chrome.runtime.id &&
      !sender.tab &&
      typeof sender.url === "string" &&
      sender.url.startsWith(extensionRoot),
  );
}

async function getTabMonitorState(refresh) {
  if (refresh) {
    return collectTabMonitorState();
  }
  const [stored, permissionGranted] = await Promise.all([
    chrome.storage.local.get([
      TAB_MONITOR_SNAPSHOT_KEY,
      "tabMonitorLastUpdated",
      TAB_MONITORING_ENABLED_KEY,
      PROTECTED_TAB_IDS_KEY,
      PROTECTED_ORIGINS_KEY,
    ]),
    tabPermissionsGranted(),
  ]);
  return {
    permissionGranted,
    tabs: permissionGranted ? stored[TAB_MONITOR_SNAPSHOT_KEY] || [] : [],
    updatedAt: permissionGranted ? stored.tabMonitorLastUpdated || null : null,
    monitoringEnabled: stored[TAB_MONITORING_ENABLED_KEY] === true,
    protectedTabIds: stored[PROTECTED_TAB_IDS_KEY] || [],
    protectedOrigins: stored[PROTECTED_ORIGINS_KEY] || [],
  };
}

async function submitOrigin(urlString) {
  const { consent, token } = await chrome.storage.local.get(["consent", "token"]);
  if (consent !== "enabled" || !token) {
    return;
  }

  let pageUrl;
  try {
    pageUrl = new URL(urlString);
  } catch {
    return;
  }
  if (
    !["http:", "https:"].includes(pageUrl.protocol) ||
    pageUrl.username ||
    pageUrl.password ||
    !pageUrl.hostname
  ) {
    return;
  }

  const origin = pageUrl.origin;
  const now = Date.now();
  const recent = await chrome.storage.session.get("recentOrigins");
  const recentOrigins = recent.recentOrigins || {};
  if (now - (recentOrigins[origin] || 0) < DISCOVERY_COOLDOWN_MS) {
    return;
  }
  recentOrigins[origin] = now;
  for (const [knownOrigin, seenAt] of Object.entries(recentOrigins)) {
    if (now - seenAt > DISCOVERY_COOLDOWN_MS) {
      delete recentOrigins[knownOrigin];
    }
  }
  const entries = Object.entries(recentOrigins)
    .sort((left, right) => right[1] - left[1])
    .slice(0, MAX_RECENT_ORIGINS);
  await chrome.storage.session.set({
    recentOrigins: Object.fromEntries(entries),
  });

  try {
    const response = await fetch(`${API_BASE}/register`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        origin,
        hostname: pageUrl.hostname,
        source: "browser_extension",
      }),
    });
    const result = await response.json();
    await chrome.storage.local.set({
      lastDiscoveryStatus: response.ok
        ? result.registration_status || "discovered"
        : result.error || `Backend returned ${response.status}`,
    });
  } catch {
    await chrome.storage.local.set({
      lastDiscoveryStatus: "Local backend unavailable",
    });
  }
}

chrome.webNavigation.onCompleted.addListener((details) => {
  if (details.frameId !== 0 || !details.url) {
    return;
  }
  void submitOrigin(details.url);
});

function normalizeWebsiteOrigin(value) {
  if (typeof value !== "string") {
    return null;
  }
  try {
    const parsed = new URL(value);
    if (
      !["http:", "https:"].includes(parsed.protocol) ||
      parsed.username ||
      parsed.password ||
      parsed.pathname !== "/" ||
      parsed.search ||
      parsed.hash ||
      !parsed.hostname
    ) {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

async function updatePageMetricsScript(origins) {
  const patterns = [...new Set(origins.map((origin) => `${origin}/*`))];
  const existing = await chrome.scripting.getRegisteredContentScripts({
    ids: [PAGE_METRICS_SCRIPT_ID],
  });
  if (existing.length) {
    await chrome.scripting.unregisterContentScripts({
      ids: [PAGE_METRICS_SCRIPT_ID],
    });
  }
  if (patterns.length) {
    await chrome.scripting.registerContentScripts([{
      id: PAGE_METRICS_SCRIPT_ID,
      matches: patterns,
      js: ["page_metrics.js"],
      runAt: "document_idle",
      allFrames: false,
      persistAcrossSessions: true,
    }]);
  }
}

async function enablePageMetrics(origins) {
  const { consent, token } = await chrome.storage.local.get(["consent", "token"]);
  if (consent !== "enabled" || !token) {
    throw new Error("Enable browser discovery and pair the extension first.");
  }
  const normalized = [...new Set(
    (Array.isArray(origins) ? origins : [])
      .map(normalizeWebsiteOrigin)
      .filter(Boolean),
  )];
  const permitted = [];
  for (const origin of normalized) {
    if (await chrome.permissions.contains({ origins: [`${origin}/*`] })) {
      permitted.push(origin);
    }
  }
  if (!permitted.length) {
    throw new Error("No authorized website permissions were granted.");
  }

  await chrome.storage.local.set({
    pageMetricsEnabled: true,
    pageMetricsOrigins: permitted,
  });
  await updatePageMetricsScript(permitted);

  const tabs = await chrome.tabs.query({
    url: permitted.map((origin) => `${origin}/*`),
  });
  const failures = [];
  for (const tab of tabs) {
    if (typeof tab.id !== "number") {
      continue;
    }
    try {
      await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        files: ["page_metrics.js"],
        world: "ISOLATED",
      });
    } catch (error) {
      failures.push(error instanceof Error ? error.message : String(error));
    }
  }
  return { enabledOrigins: permitted.length, activeTabs: tabs.length, failures };
}

async function disablePageMetrics() {
  const { pageMetricsOrigins = [] } = await chrome.storage.local.get([
    "pageMetricsOrigins",
  ]);
  await stopPageMetricsForOrigins(pageMetricsOrigins);
  await chrome.storage.local.set({
    pageMetricsEnabled: false,
    pageMetricsOrigins: [],
  });
  await updatePageMetricsScript([]);
  if (pageMetricsOrigins.length) {
    await chrome.permissions.remove({
      origins: pageMetricsOrigins.map((origin) => `${origin}/*`),
    });
  }
}

function originFromSender(sender) {
  try {
    const senderUrl = new URL(sender.url);
    if (
      ["http:", "https:"].includes(senderUrl.protocol) &&
      !senderUrl.username &&
      !senderUrl.password
    ) {
      return senderUrl.origin;
    }
  } catch {
    return null;
  }
  return null;
}

async function trackPageMetricsTab(sender) {
  const origin = originFromSender(sender);
  if (!sender.tab || typeof sender.tab.id !== "number" || !origin) {
    return;
  }
  const { consent, pageMetricsEnabled, pageMetricsOrigins = [] } =
    await chrome.storage.local.get([
      "consent",
      "pageMetricsEnabled",
      "pageMetricsOrigins",
    ]);
  if (
    consent !== "enabled" ||
    !pageMetricsEnabled ||
    !pageMetricsOrigins.includes(origin) ||
    !(await chrome.permissions.contains({ origins: [`${origin}/*`] }))
  ) {
    return;
  }
  const { pageMetricsTabs = {} } =
    await chrome.storage.session.get("pageMetricsTabs");
  const tabIds = new Set(pageMetricsTabs[origin] || []);
  tabIds.add(sender.tab.id);
  pageMetricsTabs[origin] = [...tabIds];
  await chrome.storage.session.set({ pageMetricsTabs });
}

async function stopPageMetricsForOrigins(origins) {
  const { pageMetricsTabs = {} } =
    await chrome.storage.session.get("pageMetricsTabs");
  for (const origin of origins) {
    const tabIds = pageMetricsTabs[origin] || [];
    for (const tabId of tabIds) {
      try {
        await chrome.tabs.sendMessage(tabId, {
          type: "SDP_STOP_PAGE_METRICS",
        });
      } catch {
        // A tab may have closed or navigated before it could be stopped.
      }
    }
    delete pageMetricsTabs[origin];
  }
  await chrome.storage.session.set({ pageMetricsTabs });
}

async function submitPageMetrics(payload, sender) {
  const senderOrigin = originFromSender(sender);
  const payloadOrigin = normalizeWebsiteOrigin(payload?.origin);
  if (
    !sender.tab ||
    !Number.isInteger(sender.tab.id) ||
    sender.tab.id < 0 ||
    !senderOrigin ||
    payloadOrigin !== senderOrigin
  ) {
    return { ok: false, error: "Page metric origin did not match its tab." };
  }
  const {
    consent,
    token,
    pageMetricsEnabled,
    pageMetricsOrigins = [],
  } = await chrome.storage.local.get([
    "consent",
    "token",
    "pageMetricsEnabled",
    "pageMetricsOrigins",
  ]);
  if (
    consent !== "enabled" ||
    !pageMetricsEnabled ||
    !token ||
    !pageMetricsOrigins.includes(senderOrigin) ||
    !(await chrome.permissions.contains({
      origins: [`${senderOrigin}/*`],
    }))
  ) {
    return { ok: false, error: "Page metrics are not authorized for this site." };
  }

  try {
    const response = await fetch(`${API_BASE}/page-metrics`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ ...payload, tab_id: sender.tab.id }),
    });
    const result = await response.json();
    const status = response.ok
      ? "Page metrics sent"
      : result.error || `Backend returned ${response.status}`;
    await chrome.storage.local.set({ lastPageMetricsStatus: status });
    return response.ok
      ? { ok: true }
      : { ok: false, error: status };
  } catch (error) {
    const status =
      error instanceof Error ? error.message : "Local backend unavailable";
    await chrome.storage.local.set({ lastPageMetricsStatus: status });
    return { ok: false, error: status };
  }
}

async function scanOpenTabs() {
  const { consent, token } = await chrome.storage.local.get(["consent", "token"]);
  if (consent !== "enabled" || !token) {
    throw new Error("Enable browser discovery and pair the extension first.");
  }

  const statusResponse = await fetch(`${API_BASE}/status`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  const status = await statusResponse.json();
  if (!statusResponse.ok) {
    throw new Error(status.error || `Backend returned HTTP ${statusResponse.status}.`);
  }
  if (status.mode !== "enabled") {
    throw new Error("Enable discovery in the SDP dashboard before scanning tabs.");
  }

  const tabs = await chrome.tabs.query({});
  if (tabs.length > MAX_OPEN_TABS) {
    throw new Error(
      `This browser has ${tabs.length} tabs; the safe scan limit is ${MAX_OPEN_TABS}.`,
    );
  }
  const origins = [];
  for (const tab of tabs) {
    if (typeof tab.url !== "string") {
      continue;
    }
    try {
      const pageUrl = new URL(tab.url);
      if (
        ["http:", "https:"].includes(pageUrl.protocol) &&
        !pageUrl.username &&
        !pageUrl.password &&
        pageUrl.hostname
      ) {
        origins.push(pageUrl.origin);
      }
    } catch {
      continue;
    }
  }

  const response = await fetch(`${API_BASE}/open-tabs`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ origins }),
  });
  const result = await response.json();
  if (!response.ok) {
    throw new Error(result.error || `Backend returned HTTP ${response.status}.`);
  }
  const scanLabel =
    `${result.website_count} website(s) · ` +
    new Date(result.scanned_at).toLocaleString();
  await chrome.storage.local.set({ lastOpenTabsScan: scanLabel });
  return {
    ok: true,
    tabCount: result.tab_count,
    websiteCount: result.website_count,
    skippedPrivate: result.skipped_private,
  };
}

async function optimizerRequest(path, token, options = {}) {
  const headers = {
    Authorization: `Bearer ${token}`,
    ...(options.body ? { "Content-Type": "application/json" } : {}),
    ...options.headers,
  };
  const response = await fetch(`${OPTIMIZER_API}${path}`, {
    ...options,
    headers,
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

function optimizerSnapshot(state) {
  return {
    captured_at: new Date(state.updatedAt).toISOString(),
    tabs: state.tabs.map((tab) => ({
      tab_id: tab.tabId,
      origin: tab.origin,
      active: tab.active,
      pinned: tab.pinned,
      audible: tab.audible,
      discarded: tab.discarded,
      protected: tab.protectedByTabId || tab.protectedByOrigin,
      status: tab.status,
      last_accessed: tab.lastAccessed,
    })),
  };
}

async function submitOptimizerResult(
  token,
  commandId,
  resultCode,
  actionAttempted = false,
) {
  return optimizerRequest("/commands/results", token, {
    method: "POST",
    body: JSON.stringify({
      command_id: commandId,
      result_code: resultCode,
      action_attempted: actionAttempted,
    }),
  });
}

function optimizerResult(resultCode, actionAttempted = false) {
  return { resultCode, actionAttempted };
}

async function executeOptimizerCommand(command, token) {
  if (
    !command ||
    typeof command.command_id !== "string" ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(
      command.command_id,
    ) ||
    command.operation !== "discard_tab" ||
    !Number.isInteger(command.tab_id) ||
    command.tab_id < 0 ||
    !["manual", "autonomous"].includes(command.source)
  ) {
    return optimizerResult("api_error");
  }
  const commandCreatedAt = Date.parse(command.created_at);
  if (
    !Number.isFinite(commandCreatedAt) ||
    commandCreatedAt > Date.now() ||
    Date.now() - commandCreatedAt > MAX_OPTIMIZER_COMMAND_AGE_MS
  ) {
    return optimizerResult("state_changed");
  }
  let serverProtectedOrigins;
  try {
    const optimizerStatus = await optimizerRequest(
      command.source === "autonomous" ? "/autonomous/status" : "/status",
      token,
    );
    if (
      command.source === "autonomous" &&
      (optimizerStatus.enabled !== true ||
        optimizerStatus.extension_connected !== true)
    ) {
      return optimizerResult("state_changed");
    }
    if (
      command.source === "manual" &&
      optimizerStatus.enabled !== true
    ) {
      return optimizerResult("state_changed");
    }
    serverProtectedOrigins = normalizedProtection(
      optimizerStatus.protected_origins,
      tabOrigin,
    );
  } catch {
    return optimizerResult("api_error");
  }
  if (serverProtectedOrigins.includes(command.origin)) {
    return optimizerResult("protected");
  }

  const stored = await chrome.storage.local.get([
    PROTECTED_TAB_IDS_KEY,
    PROTECTED_ORIGINS_KEY,
  ]);
  const protectedTabIds = normalizedProtection(
    stored[PROTECTED_TAB_IDS_KEY],
    normalizeProtectedTabId,
  );
  const protectedOrigins = normalizedProtection(
    stored[PROTECTED_ORIGINS_KEY],
    tabOrigin,
  );
  let tab;
  try {
    tab = await chrome.tabs.get(command.tab_id);
  } catch {
    return optimizerResult("tab_missing");
  }
  const currentState = tabState(
    tab,
    protectedTabIds,
    protectedOrigins,
    Date.now(),
  );
  if (
    !currentState.origin ||
    currentState.origin !== command.origin
  ) {
    return optimizerResult("state_changed");
  }
  if (currentState.protectedByTabId || currentState.protectedByOrigin) {
    return optimizerResult("protected");
  }
  if (currentState.discarded) {
    return optimizerResult("already_discarded");
  }
  if (
    currentState.active ||
    currentState.pinned ||
    currentState.audible ||
    currentState.status !== "complete"
  ) {
    return optimizerResult("state_changed");
  }
  if (
    command.expected_last_accessed !== null &&
    command.expected_last_accessed !== undefined &&
    currentState.lastAccessed !== command.expected_last_accessed
  ) {
    return optimizerResult("state_changed");
  }

  let discardAttempted = false;
  try {
    discardAttempted = true;
    await chrome.tabs.discard(command.tab_id);
    const discardedTab = await chrome.tabs.get(command.tab_id);
    return optimizerResult(
      discardedTab.discarded === true ? "discarded" : "api_error",
      discardAttempted,
    );
  } catch {
    try {
      const latestTab = await chrome.tabs.get(command.tab_id);
      return optimizerResult(
        latestTab.discarded === true ? "discarded" : "api_error",
        discardAttempted,
      );
    } catch {
      return optimizerResult("tab_missing", discardAttempted);
    }
  }
}

async function publishOptimizerSnapshot(token, state) {
  await optimizerRequest("/snapshots", token, {
    method: "POST",
    body: JSON.stringify(optimizerSnapshot(state)),
  });
}

async function sendStoredOptimizerResults(token) {
  const { browserOptimizerResults = {} } = await chrome.storage.local.get(
    "browserOptimizerResults",
  );
  let changed = false;
  for (const [commandId, result] of Object.entries(browserOptimizerResults)) {
    if (result.submitted) {
      continue;
    }
    try {
      await submitOptimizerResult(
        token,
        commandId,
        result.resultCode,
        typeof result.actionAttempted === "boolean"
          ? result.actionAttempted
          : ["discarded", "api_error"].includes(result.resultCode),
      );
      browserOptimizerResults[commandId] = { ...result, submitted: true };
      changed = true;
    } catch {
      break;
    }
  }
  if (changed) {
    await chrome.storage.local.set({ browserOptimizerResults });
  }
}

async function runBrowserOptimizerCycle() {
  const stored = await chrome.storage.local.get([
    "token",
    "browserOptimizerEnabled",
    "browserOptimizerResults",
  ]);
  if (stored.browserOptimizerEnabled !== true || !stored.token) {
    return { enabled: false };
  }
  if (!(await tabPermissionsGranted())) {
    throw new Error("Grant optional tab access to run browser optimization.");
  }

  const status = await optimizerRequest("/status", stored.token);
  if (!status.enabled) {
    await chrome.storage.local.set({
      browserOptimizerEnabled: false,
      lastBrowserOptimizerStatus: "Disabled in backend",
    });
    await chrome.alarms.clear(OPTIMIZER_ALARM);
    return { enabled: false };
  }
  await optimizerRequest("/settings", stored.token, {
    method: "POST",
    body: JSON.stringify({ enabled: true }),
  });

  const state = await collectTabMonitorState();
  await publishOptimizerSnapshot(stored.token, state);
  await sendStoredOptimizerResults(stored.token);
  const { commands = [] } = await optimizerRequest("/commands?limit=20", stored.token);
  const results = {
    ...(stored.browserOptimizerResults || {}),
  };
  for (const command of commands) {
    if (results[command.command_id]) {
      continue;
    }
    const outcome = await executeOptimizerCommand(command, stored.token);
    results[command.command_id] = {
      ...outcome,
      submitted: false,
    };
    await chrome.storage.local.set({ browserOptimizerResults: results });
    try {
      await submitOptimizerResult(
        stored.token,
        command.command_id,
        outcome.resultCode,
        outcome.actionAttempted,
      );
      results[command.command_id].submitted = true;
    } catch {
      await chrome.storage.local.set({
        browserOptimizerResults: results,
        lastBrowserOptimizerStatus: "Command result will retry on next poll",
      });
    }
  }
  const trimmedResults = Object.fromEntries(
    Object.entries(results).slice(-200),
  );
  await chrome.storage.local.set({
    browserOptimizerResults: trimmedResults,
    lastBrowserOptimizerStatus: `Active · ${commands.length} command(s) checked`,
  });
  return { enabled: true, commandCount: commands.length };
}

async function setBrowserOptimizerEnabled(enabled) {
  if (typeof enabled !== "boolean") {
    throw new Error("Optimization setting must be enabled or disabled.");
  }
  if (enabled && !(await tabPermissionsGranted())) {
    throw new Error("Grant optional tab access before enabling optimization.");
  }
  const { token } = await chrome.storage.local.get("token");
  if (!token) {
    throw new Error("Pair the extension before enabling browser optimization.");
  }
  await optimizerRequest("/settings", token, {
    method: "POST",
    body: JSON.stringify({ enabled }),
  });
  await chrome.storage.local.set({
    browserOptimizerEnabled: enabled,
    lastBrowserOptimizerStatus: enabled ? "Enabled" : "Disabled",
  });
  if (enabled) {
    await chrome.alarms.create(OPTIMIZER_ALARM, {
      periodInMinutes: OPTIMIZER_INTERVAL_MINUTES,
    });
    await runBrowserOptimizerCycle();
  } else {
    await chrome.alarms.clear(OPTIMIZER_ALARM);
  }
  return { enabled };
}

async function queueOptimizerDiscard(tabId, origin) {
  if (!(await tabPermissionsGranted())) {
    throw new Error("Grant optional tab access before queueing tab operations.");
  }
  const { token, browserOptimizerEnabled } = await chrome.storage.local.get([
    "token",
    "browserOptimizerEnabled",
  ]);
  if (!token || browserOptimizerEnabled !== true) {
    throw new Error("Enable browser optimization and pair the extension first.");
  }
  if (!Number.isInteger(tabId) || tabId < 0 || !tabOrigin(`${origin}/`)) {
    throw new Error("Tab command metadata is invalid.");
  }
  const command = await optimizerRequest("/commands", token, {
    method: "POST",
    body: JSON.stringify({
      command_id: crypto.randomUUID(),
      operation: "discard_tab",
      tab_id: tabId,
      origin,
    }),
  });
  await runBrowserOptimizerCycle();
  return command;
}

async function ensureOptimizerAlarm() {
  const { browserOptimizerEnabled } = await chrome.storage.local.get(
    "browserOptimizerEnabled",
  );
  if (browserOptimizerEnabled === true) {
    const existing = await chrome.alarms.get(OPTIMIZER_ALARM);
    if (!existing) {
      await chrome.alarms.create(OPTIMIZER_ALARM, {
        periodInMinutes: OPTIMIZER_INTERVAL_MINUTES,
      });
    }
  } else {
    await chrome.alarms.clear(OPTIMIZER_ALARM);
  }
}

chrome.permissions.onRemoved.addListener(({ origins = [], permissions = [] }) => {
  if (permissions.includes("tabs")) {
    void chrome.storage.local.set({
      [TAB_MONITOR_SNAPSHOT_KEY]: [],
      tabMonitorLastUpdated: null,
      [TAB_MONITORING_ENABLED_KEY]: false,
      browserOptimizerEnabled: false,
    }).catch(() => {
      console.warn("SDP saved tab state could not be cleared.");
    });
    void chrome.alarms.clear(TAB_MONITOR_ALARM).catch(() => {
      console.warn("SDP tab monitoring alarm could not be cleared.");
    });
    void chrome.alarms.clear(OPTIMIZER_ALARM).catch(() => {
      console.warn("SDP optimizer polling alarm could not be cleared.");
    });
  }
  if (!origins.length) {
    return;
  }
  void (async () => {
    const { pageMetricsOrigins = [] } = await chrome.storage.local.get(
      "pageMetricsOrigins",
    );
    const stillPermitted = [];
    for (const origin of pageMetricsOrigins) {
      if (await chrome.permissions.contains({ origins: [`${origin}/*`] })) {
        stillPermitted.push(origin);
      }
    }
    await stopPageMetricsForOrigins(
      pageMetricsOrigins.filter((origin) => !stillPermitted.includes(origin)),
    );
    await chrome.storage.local.set({
      pageMetricsOrigins: stillPermitted,
      pageMetricsEnabled: stillPermitted.length > 0,
    });
    await updatePageMetricsScript(stillPermitted);
  })();
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "SDP_PAGE_METRICS_STARTED") {
    void trackPageMetricsTab(sender).catch((error) =>
      chrome.storage.local.set({
        lastPageMetricsStatus:
          error instanceof Error ? error.message : String(error),
      }),
    );
    return false;
  }
  if (message?.type === "SDP_SCAN_OPEN_TABS") {
    void scanOpenTabs().then(
      sendResponse,
      (error) => sendResponse({
        ok: false,
        error: error instanceof Error ? error.message : String(error),
      }),
    );
    return true;
  }
  if (message?.type === "SDP_PAGE_METRICS") {
    void submitPageMetrics(message.payload, sender).then(
      sendResponse,
      (error) => sendResponse({
        ok: false,
        error: error instanceof Error ? error.message : String(error),
      }),
    );
    return true;
  }
  if (message?.type === "SDP_ENABLE_PAGE_METRICS") {
    void enablePageMetrics(message.origins).then(
      (result) => sendResponse({ ok: true, ...result }),
      (error) => sendResponse({
        ok: false,
        error: error instanceof Error ? error.message : String(error),
      }),
    );
    return true;
  }
  if (message?.type === "SDP_DISABLE_PAGE_METRICS") {
    void disablePageMetrics().then(
      () => sendResponse({ ok: true }),
      (error) => sendResponse({
        ok: false,
        error: error instanceof Error ? error.message : String(error),
      }),
    );
    return true;
  }
  if (message?.type === "SDP_GET_TAB_MONITOR_STATE") {
    if (!isExtensionUiSender(sender)) {
      sendResponse({
        ok: false,
        error: "Tab state is available only in the extension popup.",
      });
      return false;
    }
    void getTabMonitorState(message.refresh === true).then(
      (state) => sendResponse({ ok: true, ...state }),
      (error) => sendResponse({
        ok: false,
        error: error instanceof Error ? error.message : "Could not read tab state.",
      }),
    );
    return true;
  }
  if (message?.type === "SDP_SET_TAB_PROTECTION") {
    if (!isExtensionUiSender(sender)) {
      sendResponse({
        ok: false,
        error: "Tab protection can only be changed in the extension popup.",
      });
      return false;
    }
    void setTabProtection(message).then(
      (state) => sendResponse({ ok: true, ...state }),
      (error) => sendResponse({
        ok: false,
        error: error instanceof Error ? error.message : "Could not update tab protection.",
      }),
    );
    return true;
  }
  if (message?.type === "SDP_CLEAR_TAB_PROTECTIONS") {
    if (!isExtensionUiSender(sender)) {
      sendResponse({
        ok: false,
        error: "Tab protection can only be changed in the extension popup.",
      });
      return false;
    }
    void clearTabProtections().then(
      (state) => sendResponse({ ok: true, ...state }),
      (error) => sendResponse({
        ok: false,
        error: error instanceof Error ? error.message : "Could not clear tab protection.",
      }),
    );
    return true;
  }
  if (message?.type === "SDP_SET_TAB_MONITORING") {
    if (!isExtensionUiSender(sender)) {
      sendResponse({
        ok: false,
        error: "Tab monitoring can only be changed in the extension popup.",
      });
      return false;
    }
    void setTabMonitoringEnabled(message.enabled).then(
      (state) => sendResponse({ ok: true, ...state }),
      (error) => sendResponse({
        ok: false,
        error: error instanceof Error ? error.message : "Could not update tab monitoring.",
      }),
    );
    return true;
  }
  if (message?.type === "SDP_SET_BROWSER_OPTIMIZER") {
    if (!isExtensionUiSender(sender)) {
      sendResponse({
        ok: false,
        error: "Browser optimization can only be changed in the extension popup.",
      });
      return false;
    }
    void setBrowserOptimizerEnabled(message.enabled).then(
      (result) => sendResponse({ ok: true, ...result }),
      (error) => sendResponse({
        ok: false,
        error: error instanceof Error ? error.message : "Could not update browser optimization.",
      }),
    );
    return true;
  }
  if (message?.type === "SDP_QUEUE_BROWSER_DISCARD") {
    if (!isExtensionUiSender(sender)) {
      sendResponse({
        ok: false,
        error: "Tab commands can only be queued from the extension popup.",
      });
      return false;
    }
    void queueOptimizerDiscard(message.tabId, message.origin).then(
      (result) => sendResponse({ ok: true, ...result }),
      (error) => sendResponse({
        ok: false,
        error: error instanceof Error ? error.message : "Could not queue browser operation.",
      }),
    );
    return true;
  }
  if (message?.type === "SDP_DISCARD_ELIGIBLE_TABS") {
    if (!isExtensionUiSender(sender)) {
      sendResponse({
        ok: false,
        error: "Tab discarding can only be started in the extension popup.",
      });
      return false;
    }
    void discardEligibleTabs().then(
      (state) => sendResponse({ ok: true, ...state }),
      (error) => sendResponse({
        ok: false,
        error: error instanceof Error ? error.message : "Could not discard tabs.",
      }),
    );
    return true;
  }
  return false;
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === TAB_MONITOR_ALARM) {
    void chrome.storage.local.get(TAB_MONITORING_ENABLED_KEY).then((stored) => {
      if (stored[TAB_MONITORING_ENABLED_KEY] === true) {
        return collectTabMonitorState();
      }
      return undefined;
    }).catch(() => {
      console.warn("SDP tab-state collection failed.");
    });
  }
  if (alarm.name === OPTIMIZER_ALARM) {
    void runBrowserOptimizerCycle().catch(() => {
      void chrome.storage.local.set({
        lastBrowserOptimizerStatus: "Backend polling failed",
      });
      console.warn("SDP browser optimizer polling failed.");
    });
  }
});

chrome.runtime.onInstalled.addListener(() => {
  void ensureTabMonitorAlarm().catch(() => {
    console.warn("SDP tab monitoring alarm could not be started.");
  });
  void ensureOptimizerAlarm().catch(() => {
    console.warn("SDP optimizer polling alarm could not be started.");
  });
});

chrome.runtime.onStartup.addListener(() => {
  void ensureTabMonitorAlarm().catch(() => {
    console.warn("SDP tab monitoring alarm could not be started.");
  });
  void ensureOptimizerAlarm().catch(() => {
    console.warn("SDP optimizer polling alarm could not be started.");
  });
});

void ensureTabMonitorAlarm().catch(() => {
  console.warn("SDP tab monitoring alarm could not be started.");
});
void ensureOptimizerAlarm().catch(() => {
  console.warn("SDP optimizer polling alarm could not be started.");
});
