const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const backgroundSource = fs.readFileSync(
  path.join(__dirname, "..", "browser_extension", "background.js"),
  "utf8",
);

function event() {
  return { addListener() {} };
}

function loadBackground(
  tabs,
  storedValues = {},
  changingTabs = new Map(),
  fetchImpl = async () => ({
    ok: true,
    async json() {
      return {
        enabled: true,
        extension_connected: true,
        protected_origins: [],
      };
    },
  }),
) {
  const chrome = {
    runtime: {
      id: "test-extension",
      getURL: (value) => `chrome-extension://test-extension${value}`,
      onMessage: event(),
      onInstalled: event(),
      onStartup: event(),
    },
    storage: {
      local: {
        async get(keys) {
          const names = Array.isArray(keys) ? keys : [keys];
          return Object.fromEntries(
            names
              .filter((name) => name in storedValues)
              .map((name) => [name, storedValues[name]]),
          );
        },
        async set(values) {
          Object.assign(storedValues, values);
        },
      },
      session: {
        async get() {
          return {};
        },
        async set() {},
      },
    },
    permissions: {
      async contains() {
        return true;
      },
      onRemoved: event(),
    },
    tabs: {
      async query() {
        return tabs.map((tab) => ({ ...tab }));
      },
      async get(tabId) {
        const tab = tabs.find((candidate) => candidate.id === tabId);
        if (!tab) {
          throw new Error("Tab closed");
        }
        Object.assign(tab, changingTabs.get(tabId) || {});
        return { ...tab };
      },
      async discard(tabId) {
        const tab = tabs.find((candidate) => candidate.id === tabId);
        tab.discarded = true;
        return { ...tab };
      },
      async sendMessage() {},
    },
    alarms: {
      onAlarm: event(),
      async get() {
        return null;
      },
      async create() {},
      async clear() {},
    },
    webNavigation: { onCompleted: event() },
    scripting: {
      async getRegisteredContentScripts() {
        return [];
      },
      async unregisterContentScripts() {},
      async registerContentScripts() {},
      async executeScript() {},
    },
  };
  const context = vm.createContext({
    chrome,
    URL,
    fetch: fetchImpl,
    console: { warn() {} },
  });
  vm.runInContext(backgroundSource, context);
  return { context, storedValues, tabs, chrome };
}

test("tab state stores only origins and requires all discard conditions", () => {
  const { context } = loadBackground([]);
  const state = JSON.parse(vm.runInContext(
    `JSON.stringify(tabState({
      id: 12,
      url: "https://example.test/private/path?token=hidden",
      active: false,
      pinned: false,
      audible: false,
      discarded: false,
      status: "complete",
      lastAccessed: 1234,
    }, [], [], 5678))`,
    context,
  ));

  assert.equal(state.origin, "https://example.test");
  assert.equal(state.eligibleToDiscard, true);
  assert.equal(state.lastAccessed, 1234);
  assert.equal("url" in state, false);
  assert.equal("title" in state, false);
  assert.equal(
    vm.runInContext('tabOrigin("chrome-extension://abc/popup.html")', context),
    null,
  );
  assert.equal(
    vm.runInContext('tabOrigin("chrome://settings/")', context),
    null,
  );
  assert.equal(
    vm.runInContext(
      'tabOrigin("https://chromewebstore.google.com/detail/example")',
      context,
    ),
    null,
  );
});

test("tab and origin protections are persisted in extension storage", async () => {
  const { context, storedValues } = loadBackground([]);
  await vm.runInContext(
    '(async () => { ' +
      'await setTabProtection({tabId: 31, protected: true}); ' +
      'await setTabProtection({origin: "https://protected.test:443/", protected: true}); ' +
      '})()',
    context,
  );

  assert.equal(storedValues.protectedTabIds.includes(31), true);
  assert.equal(storedValues.protectedOrigins.includes("https://protected.test"), true);
});

test("discard rechecks current state and never discards protected or ineligible tabs", async () => {
  const tabs = [
    { id: 1, url: "https://eligible.test/path?q=secret", status: "complete" },
    { id: 2, url: "https://active.test/", active: true, status: "complete" },
    { id: 3, url: "https://pinned.test/", pinned: true, status: "complete" },
    { id: 4, url: "https://audible.test/", audible: true, status: "complete" },
    { id: 5, url: "https://protected.test/", status: "complete" },
    { id: 6, url: "https://protected-id.test/", status: "complete" },
    { id: 7, url: "https://discarded.test/", discarded: true, status: "complete" },
    { id: 8, url: "chrome://settings/", status: "complete" },
    { id: 9, url: "https://changed.test/", status: "complete" },
    { id: 10, url: "https://already-discarded.test/", status: "complete" },
  ];
  const { context, storedValues } = loadBackground(
    tabs,
    {
      protectedTabIds: [6],
      protectedOrigins: ["https://protected.test"],
    },
    new Map([
      [9, { active: true }],
      [10, { discarded: true }],
    ]),
  );
  const result = JSON.parse(await vm.runInContext(
    "(async () => JSON.stringify(await discardEligibleTabs()))()",
    context,
  ));

  assert.equal(result.candidateCount, 3);
  assert.equal(result.discardedCount, 1);
  assert.equal(result.alreadyDiscardedCount, 1);
  assert.equal(result.changedStateCount, 1);
  assert.equal(result.unverifiedCount, 0);
  assert.equal(result.skippedCount, 2);
  assert.equal(tabs.find((tab) => tab.id === 1).discarded, true);
  for (const tabId of [2, 3, 4, 5, 6, 8, 9]) {
    assert.equal(Boolean(tabs.find((tab) => tab.id === tabId).discarded), false);
  }
  assert.equal(tabs.find((tab) => tab.id === 7).discarded, true);
  assert.equal(tabs.find((tab) => tab.id === 10).discarded, true);
  assert.ok(
    storedValues.tabMonitorSnapshot.every(
      (tab) => !("url" in tab) && !("title" in tab),
    ),
  );
});

test("remote discard commands recheck origin, protection, and tab state", async () => {
  const tabs = [
    { id: 21, url: "https://eligible.test/path", status: "complete" },
    { id: 22, url: "https://protected.test/", status: "complete" },
    { id: 23, url: "https://changed.test/", status: "complete", active: true },
    { id: 24, url: "https://interacted.test/", status: "complete", lastAccessed: 200 },
  ];
  const { context } = loadBackground(tabs, {
    protectedOrigins: ["https://protected.test"],
  });
  const result = await vm.runInContext(
    `(async () => ({
      eligible: await executeOptimizerCommand({
        command_id: "11111111-1111-4111-8111-111111111111",
        source: "manual",
        operation: "discard_tab",
        tab_id: 21,
        origin: "https://eligible.test",
        created_at: new Date().toISOString(),
      }),
      protected: await executeOptimizerCommand({
        command_id: "22222222-2222-4222-8222-222222222222",
        source: "manual",
        operation: "discard_tab",
        tab_id: 22,
        origin: "https://protected.test",
        created_at: new Date().toISOString(),
      }),
      changedOrigin: await executeOptimizerCommand({
        command_id: "33333333-3333-4333-8333-333333333333",
        source: "manual",
        operation: "discard_tab",
        tab_id: 21,
        origin: "https://other.test",
        created_at: new Date().toISOString(),
      }),
      active: await executeOptimizerCommand({
        command_id: "44444444-4444-4444-8444-444444444444",
        source: "manual",
        operation: "discard_tab",
        tab_id: 23,
        origin: "https://changed.test",
        created_at: new Date().toISOString(),
      }),
      interacted: await executeOptimizerCommand({
        command_id: "88888888-8888-4888-8888-888888888888",
        source: "manual",
        operation: "discard_tab",
        tab_id: 24,
        origin: "https://interacted.test",
        created_at: new Date().toISOString(),
        expected_last_accessed: 100,
      }),
    }))()`,
    context,
  );
  assert.deepEqual(JSON.parse(JSON.stringify(result)), {
    eligible: { resultCode: "discarded", actionAttempted: true },
    protected: { resultCode: "protected", actionAttempted: false },
    changedOrigin: { resultCode: "state_changed", actionAttempted: false },
    active: { resultCode: "state_changed", actionAttempted: false },
    interacted: { resultCode: "state_changed", actionAttempted: false },
  });
  assert.equal(tabs.find((tab) => tab.id === 21).discarded, true);
  assert.equal(tabs.find((tab) => tab.id === 22).discarded, undefined);
  assert.equal(tabs.find((tab) => tab.id === 23).discarded, undefined);
  assert.equal(tabs.find((tab) => tab.id === 24).discarded, undefined);
});

test("dashboard-managed website protections are rechecked before discard", async () => {
  const tab = {
    id: 25,
    url: "https://dashboard-protected.test/page",
    status: "complete",
  };
  const fetchImpl = async () => ({
    ok: true,
    async json() {
      return {
        enabled: true,
        extension_connected: true,
        protected_origins: ["https://dashboard-protected.test"],
      };
    },
  });
  const { context, tabs } = loadBackground([tab], {}, new Map(), fetchImpl);
  const result = await vm.runInContext(
    `(async () => executeOptimizerCommand({
      command_id: "99999999-9999-4999-8999-999999999999",
      source: "manual",
      operation: "discard_tab",
      tab_id: 25,
      origin: "https://dashboard-protected.test",
      created_at: new Date().toISOString(),
    }, "token"))()`,
    context,
  );

  assert.deepEqual(JSON.parse(JSON.stringify(result)), {
    resultCode: "protected",
    actionAttempted: false,
  });
  assert.equal(tabs[0].discarded, undefined);
});

test("autonomous commands stop when backend optimization is disabled or disconnected", async () => {
  const command = {
    command_id: "55555555-5555-4555-8555-555555555555",
    source: "autonomous",
    operation: "discard_tab",
    tab_id: 31,
    origin: "https://eligible.test",
    created_at: new Date().toISOString(),
  };
  const tab = { id: 31, url: "https://eligible.test/path", status: "complete" };
  const disabled = loadBackground(
    [{ ...tab }],
    {},
    new Map(),
    async () => ({
      ok: true,
      async json() {
        return { enabled: false, extension_connected: true };
      },
    }),
  );
  const disabledResult = await vm.runInContext(
    `(async () => executeOptimizerCommand(${JSON.stringify(command)}, "token"))()`,
    disabled.context,
  );
  assert.deepEqual(JSON.parse(JSON.stringify(disabledResult)), {
    resultCode: "state_changed",
    actionAttempted: false,
  });
  assert.equal(disabled.tabs[0].discarded, undefined);

  const disconnected = loadBackground(
    [{ ...tab }],
    {},
    new Map(),
    async () => {
      throw new Error("backend unavailable");
    },
  );
  const disconnectedResult = await vm.runInContext(
    `(async () => executeOptimizerCommand(${JSON.stringify(command)}, "token"))()`,
    disconnected.context,
  );
  assert.deepEqual(JSON.parse(JSON.stringify(disconnectedResult)), {
    resultCode: "api_error",
    actionAttempted: false,
  });
  assert.equal(disconnected.tabs[0].discarded, undefined);
});

test("discard success is reported only after Chrome confirms discarded state", async () => {
  const tab = { id: 41, url: "https://verify.test/path", status: "complete" };
  const { context, chrome, tabs } = loadBackground([{ ...tab }]);
  chrome.tabs.discard = async () => ({ ...tab });
  const result = await vm.runInContext(
    `(async () => executeOptimizerCommand({
      command_id: "66666666-6666-4666-8666-666666666666",
      source: "manual",
      operation: "discard_tab",
      tab_id: 41,
      origin: "https://verify.test",
      created_at: new Date().toISOString(),
    }, "token"))()`,
    context,
  );
  assert.deepEqual(JSON.parse(JSON.stringify(result)), {
    resultCode: "api_error",
    actionAttempted: true,
  });
  assert.equal(tabs[0].discarded, undefined);
});

test("Chrome discard errors are reported without claiming success", async () => {
  const tab = { id: 42, url: "https://failure.test/path", status: "complete" };
  const { context, chrome, tabs } = loadBackground([{ ...tab }]);
  chrome.tabs.discard = async () => {
    throw new Error("Chrome rejected discard");
  };
  const result = await vm.runInContext(
    `(async () => executeOptimizerCommand({
      command_id: "77777777-7777-4777-8777-777777777777",
      source: "manual",
      operation: "discard_tab",
      tab_id: 42,
      origin: "https://failure.test",
      created_at: new Date().toISOString(),
    }, "token"))()`,
    context,
  );
  assert.deepEqual(JSON.parse(JSON.stringify(result)), {
    resultCode: "api_error",
    actionAttempted: true,
  });
  assert.equal(tabs[0].discarded, undefined);
});
