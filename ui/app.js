(() => {
  "use strict";

  const state = {
    me: null,
    projects: [],
    projectId: "",
    project: null,
    dashboard: null,
    assets: null,
    assetUrls: null,
    ports: null,
    portsOffset: 0,
    portsLoading: false,
    assetsQuery: "",
    assetsOffset: 0,
    assetsLoading: false,
    assetFilters: { technology: "", provider: "", category: "" },
    candidates: null,
    candidatesQuery: "",
    candidateFilters: { source: "", dns_status: "", ip_match: "", scope_status: "", confidence: "", interest: "" },
    candidatesOffset: 0,
    candidatesLoading: false,
    candidateDetail: null,
    assetDetail: null,
    providers: {},
    discoveryHttpEnrichment: false,
    candidateDetailRequest: 0,
    assetDetailRequest: 0,
    deleteAsset: null,
    assetDeleting: false,
    scope: null,
    scopeHistory: [],
    rules: [],
    scopeSaving: false,
    taskTypes: [],
    dnsWordlists: [],
    maxDnsWordlistBytes: 1024 * 1024,
    jobs: null,
    jobErrorsOpen: new Set(),
    users: null,
    audit: null,
    settingsProviders: null,
    proxies: null,
    proxyAvailability: null,
    proxyStatusError: "",
    proxyAction: "",
    proxyDeleteList: null,
    view: "dashboard",
    assetsTab: "hosts",
    settingsTab: "general",
  };

  const $ = (selector) => document.querySelector(selector);
  const $$ = (selector) => Array.from(document.querySelectorAll(selector));
  const dateLabel = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeZone: "UTC" });
  const timeLabel = new Intl.DateTimeFormat("en-GB", { timeStyle: "medium", timeZone: "UTC" });
  const countLabel = new Intl.NumberFormat("en");
  const dateColumns = new Set(["Time", "Finished", "Observed", "First seen", "Last seen", "Created", "Approved", "Last checked", "Last scan"]);
  const numberColumns = new Set(["Active jobs", "HTTP status", "Port", "Evaluated", "Findings", "Not applicable", "Entries", "Working", "Scans", "Times open"]);
  const wrapColumns = new Set(["Result", "URL", "Value", "Reason", "Title", "Asset", "Entity"]);
  const severityStyles = { critical: "bad", high: "bad", medium: "warn" };
  const assetMetrics = [["Hosts", "hosts"], ["IP addresses", "ips"], ["URLs", "urls"]];
  const dashboardMetrics = [...assetMetrics, ["Open ports", "open_ports"], ["Findings", "findings"], ["Jobs", "jobs"]];

  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function append(parent, ...children) {
    for (const child of children) {
      if (child === null || child === undefined) continue;
      parent.appendChild(child);
    }
    return parent;
  }

  let noticeTimer;
  function notice(message, kind = "info") {
    clearTimeout(noticeTimer);
    const node = $("#notice");
    if (!message) {
      node.hidden = true;
      node.textContent = "";
      return;
    }
    node.hidden = false;
    node.className = `notice ${kind}`;
    node.textContent = message;
    noticeTimer = setTimeout(() => {
      node.hidden = true;
      node.textContent = "";
    }, 10000);
  }

  function displayTime(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return el("span", value);
    const time = el("time", dateLabel.format(date), "table-time");
    time.dateTime = value;
    time.title = value;
    time.appendChild(el("span", `${timeLabel.format(date)} UTC`));
    return time;
  }

  function table(columns, rows, cellValue, rowClass) {
    if (!rows || rows.length === 0) {
      return el("p", "No data for this view.", "empty");
    }
    const wrapper = el("div", null, "table-wrap");
    const compactRows = columns.length > 3;
    if (compactRows) wrapper.classList.add("table-wide");
    const tbl = el("table");
    const thead = el("thead");
    const headerRow = el("tr");
    for (const column of columns) {
      const heading = el("th", column, numberColumns.has(column) ? "table-number" : "");
      heading.scope = "col";
      headerRow.appendChild(heading);
    }
    thead.appendChild(headerRow);
    const tbody = el("tbody");
    if (compactRows) {
      tbl.setAttribute("role", "table");
      thead.setAttribute("role", "rowgroup");
      tbody.setAttribute("role", "rowgroup");
      headerRow.setAttribute("role", "row");
      for (const heading of headerRow.children) heading.setAttribute("role", "columnheader");
    }
    for (const row of rows) {
      const tr = el("tr", null, rowClass ? rowClass(row) : "");
      if (compactRows) tr.setAttribute("role", "row");
      for (const column of columns) {
        const td = el("td");
        if (numberColumns.has(column)) td.classList.add("table-number");
        if (wrapColumns.has(column)) td.classList.add("table-wrap-text");
        if (compactRows) {
          td.setAttribute("role", "cell");
          td.dataset.label = column;
          if (column) {
            const label = el("span", column, "compact-cell-label");
            label.setAttribute("aria-hidden", "true");
            td.appendChild(label);
          }
        }
        const value = cellValue ? cellValue(row, column) : row[column];
        if (value instanceof Node) td.appendChild(value);
        else if (value && dateColumns.has(column)) td.appendChild(displayTime(value));
        else if (value && column === "Severity") {
          td.appendChild(el("span", value, `badge ${severityStyles[value] || ""}`));
        } else if (value && column === "Status" && statusClass(value)) {
          td.appendChild(el("span", value, `badge ${statusClass(value)}`));
        } else {
          td.append(value === null || value === undefined || value === "" ? "—" : String(value));
        }
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
    append(tbl, thead, tbody);
    wrapper.appendChild(tbl);
    return wrapper;
  }

  async function api(path, options = {}) {
    const init = {
      method: options.method || "GET",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
      cache: "no-store",
      signal: options.signal,
    };
    if (options.body !== undefined) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(options.body);
    }
    const response = await fetch(path, init);
    if (response.status === 401 && path !== "/api/auth/login" && !options.signal?.aborted) {
      showLogin();
      throw new Error("Session expired. Sign in again.");
    }
    const text = await response.text();
    let payload = null;
    try { payload = text ? JSON.parse(text) : null; } catch (_) { payload = { raw: text }; }
    if (!response.ok) {
      const message = payload?.error?.message || `HTTP ${response.status}`;
      const code = payload?.error?.code ? ` [${payload.error.code}]` : "";
      throw new Error(message + code);
    }
    return payload;
  }

  const resources = new Map();
  const projectResources = ["dashboard", "scope", "jobs", "assets", "asset-urls", "ports", "candidates", "target-catalog", "proxy-availability"];
  const dataMaxAge = 30_000;

  function invalidateResources(...names) {
    for (const name of names) {
      resources.get(name)?.controller.abort();
      resources.delete(name);
    }
  }

  function loadResource(name, path, apply, { force = false, onStart, onError, onFinish } = {}) {
    const previous = resources.get(name);
    if (previous?.path === path) {
      if (previous.promise) return previous.promise;
      if (!force && performance.now() - previous.loadedAt < dataMaxAge) return Promise.resolve();
    }
    invalidateResources(name);
    const controller = new AbortController();
    const { signal } = controller;
    const resource = { path, controller, loadedAt: previous?.path === path ? previous.loadedAt : -Infinity };
    resources.set(name, resource);
    onStart?.();
    resource.promise = (async () => {
      try {
        const value = await api(path, { signal });
        if (signal.aborted) return;
        apply?.(value);
        resource.loadedAt = performance.now();
        return value;
      } catch (error) {
        if (signal.aborted) return;
        resource.loadedAt = -Infinity;
        if (!onError) throw error;
        onError(error);
      } finally {
        resource.promise = null;
        if (!signal.aborted) onFinish?.();
      }
    })();
    return resource.promise;
  }

  function sameContent(previous, next) {
    return previous === next || JSON.stringify(previous) === JSON.stringify(next);
  }

  async function apiBytes(path) {
    const response = await fetch(path, { credentials: "same-origin", cache: "no-store" });
    if (response.status === 401) { showLogin(); throw new Error("Session expired."); }
    if (!response.ok) {
      let message = `HTTP ${response.status}`;
      try { const value = await response.json(); message = value?.error?.message || message; } catch (_) {}
      throw new Error(message);
    }
    return response.blob();
  }

  function showLogin() {
    state.me = null;
    $("#loading-view").hidden = true;
    notice("");
    $("#app-view").hidden = true;
    stopPolling();
    invalidateResources(...resources.keys());
    resetProject("");
    state.projects = [];
    resetProjectManager();
    state.taskTypes = [];
    state.providers = {};
    state.dnsWordlists = [];
    state.maxDnsWordlistBytes = 1024 * 1024;
    state.users = state.audit = state.settingsProviders = null;
    state.proxies = null;
    state.proxyStatusError = "";
    state.proxyAction = "";
    state.proxyDeleteList = null;
    $("#proxy-upload-form").reset();
    $("#proxy-paste-form").reset();
    $("#proxy-paste-dialog").close();
    $("#proxy-delete-dialog").close();
    $("#proxy-delete-description").textContent = "";
    for (const id of ["paste-error", "status-error", "error", "upload-error", "export-error", "delete-error", "list-count", "lists", "working-count"]) {
      $(`#proxies-${id}`).replaceChildren();
    }
    $("#users-list").replaceChildren();
    $("#audit-list").replaceChildren();
    $("#settings-wordlists").replaceChildren();
    markForRender(renderUsers, renderAudit, renderSettingsProviders, renderSettingsWordlists, renderProviderCatalog, renderProxies);
    $("#login-view").hidden = false;
    $("#setup-form").hidden = true;
    $("#login-form").hidden = false;
    $("#login-password").value = "";
    $("#provider-key").value = "";
    $("#provider-key-dialog").close();
    $("#wordlist-form").reset();
    $("#settings-providers").replaceChildren();
  }

  function showApp() {
    $("#loading-view").hidden = true;
    selectedModules.clear();
    scanChoices.clear();
    scanParams.clear();
    submissionKeys.clear();
    resetProject("");
    $("#login-view").hidden = true;
    $("#app-view").hidden = false;
    $("#current-user").replaceChildren(
      el("span", state.me.username),
      el("span", state.me.role, "account-role"),
    );
    const admin = state.me.role === "admin";
    $$("[data-admin-only]").forEach((node) => { node.hidden = !admin; });
    const analyst = admin || state.me.role === "analyst";
    $("#new-project-button").hidden = $("#projects-create").hidden = !analyst;
    $("#start-scanning-button").disabled = true;
    $("#save-approve-scope-button").disabled = !analyst;
    $("#add-rule-button").disabled = !analyst;
  }

  async function boot() {
    try {
      const value = await api("/api/auth/me");
      state.me = value.user;
      showApp();
      await loadProjects();
      if (!location.hash || (!state.projectId && location.hash === "#dashboard")) {
        history.replaceState(null, "", state.projectId ? "#dashboard" : "#projects");
      }
      route();
    } catch (_) {
      showLogin();
      try {
        const setup = await api("/api/auth/setup");
        $("#setup-form").hidden = !setup.required;
        $("#login-form").hidden = setup.required;
      } catch (error) {
        $("#login-error").textContent = error.message;
      }
    }
  }

  let projectListRequest = 0;
  async function loadProjects() {
    const user = state.me;
    const request = ++projectListRequest;
    const items = [];
    for (;;) {
      const page = await api(`/api/projects?limit=500&offset=${items.length}`);
      if (state.me !== user || request !== projectListRequest) return;
      items.push(...page.items);
      if (!page.items.length || items.length >= page.total) break;
    }
    state.projects = items;
    let projectId = state.projectId;
    if (!projectId) {
      try { projectId = localStorage.getItem(projectStorageKey()) || ""; } catch {}
    }
    const select = $("#project-select");
    clear(select);
    select.appendChild(new Option("Select a project…", ""));
    for (const item of state.projects) {
      const project = item.project;
      const label = `${project.name}${item.scope_status ? ` · scope ${item.scope_status}` : ""}`;
      select.appendChild(new Option(label, project.id));
    }
    const project = state.projects.find((item) => item.project.id === projectId)?.project ?? null;
    if ((project?.id || "") !== state.projectId) resetProject(project?.id || "");
    state.project = project;
    select.value = state.projectId;
    rememberProject();
    renderProjectCaption();
  }

  function projectStorageKey() {
    return `lastest.project.${state.me.id || state.me.username}`;
  }

  function rememberProject() {
    try {
      if (state.projectId) localStorage.setItem(projectStorageKey(), state.projectId);
      else localStorage.removeItem(projectStorageKey());
    } catch {
      // Keep the current selection in memory when storage is unavailable.
    }
  }

  function renderProjectCaption() {
    const item = state.projects.find(({ project }) => project.id === state.projectId);
    $("#project-name-label").textContent = item?.project.name ?? "Select a project…";
    $("#project-scope-label").textContent = item?.scope_status
      ? `Scope ${item.scope_status.replaceAll("_", " ")}`
      : "Project";
  }

  function loadTaskTypes(force = false) {
    return loadResource("task-types", "/api/task-types", (value) => {
      const taskTypes = value.task_types || [];
      const providers = value.providers || {};
      const wordlists = value.dns_wordlists || [];
      if (!sameContent(state.taskTypes, taskTypes)) {
        state.taskTypes = taskTypes;
        markForRender(renderScanModules);
      }
      if (!sameContent(state.providers, providers)) {
        state.providers = providers;
        markForRender(renderProviderCatalog);
      }
      if (!sameContent(state.dnsWordlists, wordlists)) {
        state.dnsWordlists = wordlists;
        markForRender(renderSettingsWordlists);
      }
      state.maxDnsWordlistBytes = value.limitations?.max_dns_wordlist_bytes ?? state.maxDnsWordlistBytes;
    }, { force });
  }

  function resetProject(id) {
    invalidateResources(...projectResources);
    state.projectId = id;
    state.project = state.projects.find((item) => item.project.id === id)?.project || null;
    state.assets = null;
    state.assetUrls = null;
    state.ports = null;
    state.portsOffset = 0;
    state.portsLoading = false;
    $("#ports-status").value = "";
    $("#ports-error").textContent = "";
    state.assetsQuery = "";
    state.assetsOffset = 0;
    state.assetsLoading = false;
    state.candidates = null;
    state.candidatesQuery = "";
    state.candidatesOffset = 0;
    state.candidatesLoading = false;
    state.candidateDetail = null;
    state.assetDetail = null;
    state.candidateDetailRequest++;
    state.assetDetailRequest++;
    state.deleteAsset = null;
    for (const id of ["candidate-detail-dialog", "asset-detail-dialog", "delete-asset-dialog", "cancel-scope-dialog"]) $("#" + id).close();
    state.assetFilters = { technology: "", provider: "", category: "" };
    state.candidateFilters = { source: "", dns_status: "", ip_match: "", scope_status: "", confidence: "", interest: "" };
    for (const input of $$("#assets-filter-technology, #assets-filter-provider, #assets-filter-category, #candidates-source, #candidates-dns, #candidates-ip-match, #candidates-scope, #candidates-confidence, #candidates-interest")) input.value = "";
    clearTimeout(assetsSearchTimer);
    clearTimeout(candidatesSearchTimer);
    $("#assets-search").value = "";
    $("#candidates-search").value = "";
    selectedModules.clear();
    scanParams.clear();
    state.discoveryHttpEnrichment = false;
    state.proxyAvailability = null;
    targetSelections.clear();
    settingsTargetIds = new Set();
    clearTargetPicker();
    for (const dialog of ["scan-module-dialog", "asset-target-dialog", "asset-readiness-dialog"]) $("#" + dialog).close();
    state.dashboard = null;
    state.scope = null;
    state.scopeSaving = false;
    state.scopeHistory = [];
    state.rules = [];
    state.jobs = null;
    state.jobErrorsOpen.clear();
    clearJobCards();
    recordsObserver.disconnect();
    $("#dashboard-content").hidden = true;
    for (const id of projectPanels) {
      const node = document.getElementById(id);
      panelData.delete(node);
      node.replaceChildren();
    }
    $("#scope-note").value = "";
    $("#scope-search").value = "";
    $("#rule-value").value = "";
    $("#rule-value").setCustomValidity("");
    $("#rule-exclusion").checked = false;
    $("#project-select").disabled = false;
    $("#scope-error").textContent = "";
    $("#scan-error").textContent = "";
    $("#assets-error").textContent = "";
    $("#candidates-error").textContent = "";
    for (const render of projectRenderers) pendingRenders.add(render);
  }

  function selectProject(id, dashboard = false) {
    if (id !== state.projectId) {
      resetProject(id);
      rememberProject();
      renderProjectCaption();
    }
    $("#project-select").value = id;
    notice("");
    if (dashboard) {
      if (location.hash !== "#dashboard") history.pushState(null, "", "#dashboard");
      route();
    } else {
      renderCurrent();
      refreshAndPoll();
    }
  }

  function requireProject() {
    if (state.projectId) return true;
    notice("Select a project first.", "info");
    return false;
  }

  function route() {
    if (!state.me) return;
    dismissProjectActions();
    const previous = currentSection();
    const hash = location.hash.slice(1);
    const view = hash.startsWith("settings/") ? "settings" : hash.startsWith("assets/") ? "assets" : hash;
    state.view = views.some((node) => node.dataset.view === view) ? view : "dashboard";
    if (adminViews.has(state.view) && state.me.role !== "admin") state.view = "dashboard";
    for (const node of views) node.toggleAttribute("hidden", node.dataset.view !== state.view);
    for (const node of viewHeadings) node.toggleAttribute("hidden", node.dataset.viewHeading !== state.view);
    for (const node of viewLinks) {
      const active = node.dataset.viewLink === state.view;
      node.classList.toggle("active", active);
      const current = active ? "page" : "false";
      if (node.getAttribute("aria-current") !== current) node.setAttribute("aria-current", current);
    }
    if (state.view === "settings") state.settingsTab = selectTab(settingsTabs, "settingsTab", hash.slice("settings/".length));
    if (state.view === "assets") state.assetsTab = selectTab(assetsTabs, "assetsTab", hash.slice("assets/".length));
    if (previous !== currentSection()) notice("");
    renderCurrent();
    if (state.view === "scans") updateScanLaunch();
    refreshAndPoll(state.view === "proxies" && previous !== currentSection());
  }

  const views = $$("[data-view]");
  const viewHeadings = $$("[data-view-heading]");
  const viewLinks = $$("[data-view-link]");
  const settingsTabs = $$("[data-settings-tab]");
  const assetsTabs = $$("[data-assets-tab]");
  const adminViews = new Set(["users", "settings", "proxies"]);
  let editingProvider = null;

  function selectTab(tabs, key, name) {
    const selected = tabs.find((tab) => tab.dataset[key] === name) || tabs[0];
    for (const tab of tabs) {
      const active = tab === selected;
      if (tab.getAttribute("aria-selected") !== String(active)) tab.setAttribute("aria-selected", String(active));
      if (tab.tabIndex !== (active ? 0 : -1)) tab.tabIndex = active ? 0 : -1;
      document.getElementById(tab.getAttribute("aria-controls")).toggleAttribute("hidden", !active);
    }
    if (tabs.includes(document.activeElement) && document.activeElement !== selected) selected.focus({ preventScroll: true });
    return selected.dataset[key];
  }

  function loadSettingsProviders(force = false) {
    return loadResource("providers", "/api/settings/providers", (data) => {
      if (sameContent(state.settingsProviders, data.providers)) return;
      state.settingsProviders = data.providers;
      markForRender(renderSettingsProviders);
    }, { force });
  }

  function renderSettingsProviders() {
    const node = $("#settings-providers");
    if (!state.settingsProviders) {
      node.replaceChildren(el("p", "Loading provider status…", "muted"));
      return;
    }
    node.replaceChildren(table(["Provider", "Used by", "Key", "Actions"], state.settingsProviders, (provider, column) => {
      if (column === "Provider") return provider.name;
      if (column === "Used by") return provider.applications.join(" · ");
      if (column === "Key") {
        if (provider.last_four) return el("code", `••••${provider.last_four}`);
        return el("span", provider.configured ? "Server configuration" : "Not configured", "muted");
      }
      const button = el("button", provider.configured ? "Replace key" : "Add key");
      button.type = "button";
      button.setAttribute("aria-label", `${button.textContent} for ${provider.name}`);
      button.addEventListener("click", () => openProviderKeyDialog(provider));
      return button;
    }));
  }

  function renderSettingsWordlists() {
    const node = $("#settings-wordlists");
    node.replaceChildren(table(["Name", "Source", "Entries"], state.dnsWordlists, (list, column) => {
      if (column === "Name") return list.name;
      if (column === "Source") return list.id === "default" ? "Built-in" : "Uploaded";
      return countLabel.format(list.entries);
    }));
  }

  const proxyEndpoint = "/api/admin/proxies";
  const maxPastedProxies = 5000;
  const proxyFields = {
    target_host: "target-host",
    target_port: "target-port",
    timeout_seconds: "timeout",
    negative_check_enabled: "negative-check",
    closed_target_host: "closed-host",
    closed_target_port: "closed-port",
  };

  function loadProxies(force = false) {
    if (state.proxyAction) return;
    return loadResource("proxies", `${proxyEndpoint}/lists`, (data) => {
      if (!state.proxies) {
        for (const [key, id] of Object.entries(proxyFields)) {
          const field = $(`#proxies-${id}`);
          if (field.type === "checkbox") field.checked = data.config[key];
          else field.value = data.config[key];
        }
      }
      if (!state.proxyStatusError && sameContent(state.proxies, data)) return;
      state.proxyStatusError = "";
      state.proxies = data;
      markForRender(renderProxies);
    }, {
      force,
      onError(error) {
        const message = `Could not load SOCKS status. ${error.message}. Use Refresh to try again.`;
        if (message === state.proxyStatusError) return;
        state.proxyStatusError = message;
        markForRender(renderProxies);
      },
    });
  }

  function updateProxyPasteControls(blocked) {
    const text = $("#proxies-text");
    const entries = text.value.split("\n").filter((line) => {
      const value = line.trim();
      return value && !value.startsWith("#");
    }).length;
    const overLimit = entries > maxPastedProxies;
    const count = $("#proxies-paste-count");
    const label = `${countLabel.format(entries)} / ${countLabel.format(maxPastedProxies)} entries`;
    if (count.textContent !== label) count.textContent = label;
    count.classList.toggle("over-limit", overLimit);
    text.setAttribute("aria-invalid", String(overLimit));
    text.disabled = blocked;
    $("#proxies-paste-save").disabled = blocked || !entries || overLimit;
    $("#proxies-paste-cancel").disabled = state.proxyAction === "upload";
  }

  function updateProxyControls() {
    const { lists = [], max_lists: maxLists, working_count: workingCount } = state.proxies || {};
    const runningList = lists.find((list) => list.check?.status === "running");
    const busy = Boolean(state.proxyAction);
    const full = lists.length >= maxLists;
    const file = $("#proxies-file");
    file.disabled = busy || Boolean(runningList) || full;
    $("#proxies-upload-button").disabled = file.disabled || !file.files.length;
    $("#proxies-paste-button").disabled = file.disabled;
    $("#proxies-list-limit").hidden = !full;
    if ($("#proxy-paste-dialog").open) updateProxyPasteControls(file.disabled);
    for (const button of $$("#proxies-lists [data-proxy-action]")) {
      const { proxyAction, listId } = button.dataset;
      button.disabled = busy || (proxyAction === "check" && Boolean(runningList))
        || (proxyAction === "delete" && runningList?.id === listId);
    }
    for (const format of ["txt", "json"]) {
      $(`#proxies-export-${format}`).disabled = !workingCount;
    }
    $("#proxies-delete-cancel").disabled = state.proxyAction === "delete";
    $("#proxies-delete-confirm").disabled = busy || Boolean(runningList && runningList.id === state.proxyDeleteList?.id);
    const negativeEnabled = $("#proxies-negative-check").checked;
    for (const id of Object.values(proxyFields)) {
      $(`#proxies-${id}`).disabled = !state.proxies || busy || Boolean(runningList) || (!negativeEnabled && id.startsWith("closed-"));
    }
  }

  function proxyListAction(list, action, label, className) {
    const button = el("button", label, className);
    button.type = "button";
    button.dataset.listId = list.id;
    button.dataset.proxyAction = action;
    button.setAttribute("aria-label", `${label}: ${list.filename}`);
    if (action === "delete") button.setAttribute("aria-haspopup", "dialog");
    return button;
  }

  function proxyListCell(list, column) {
    const check = list.check;
    switch (column) {
      case "List":
        return append(el("div"), el("strong", list.filename),
          append(el("div", null, "proxy-list-detail"), displayTime(list.uploaded_at)));
      case "Entries":
        return list.invalid_count
          ? append(el("div"), el("span", countLabel.format(list.total_lines)),
            el("span", `${countLabel.format(list.invalid_count)} invalid`, "proxy-list-detail"))
          : countLabel.format(list.total_lines);
      case "Working":
        return list.working_count == null ? null : countLabel.format(list.working_count);
      case "Last checked":
        return list.last_checked_at;
      case "Status": {
        if (!check) return "Not checked";
        const result = el("div");
        result.appendChild(check.status === "completed" ? el("span", "Completed", "badge ok") : jobStatusBadge(check.status));
        if (check.status === "running") {
          result.appendChild(el("span", `${countLabel.format(check.checked)} / ${countLabel.format(check.total)} checked`, "proxy-list-detail"));
        }
        if (check.error) result.appendChild(el("span", check.error, "proxy-list-detail"));
        return result;
      }
      case "Actions":
        return append(el("div", null, "button-row"), check?.status === "running"
          ? proxyListAction(list, "cancel", "Cancel check", "secondary")
          : proxyListAction(list, "check", list.last_checked_at ? "Recheck" : "Run check", "secondary"),
          proxyListAction(list, "delete", "Delete", "danger"));
    }
  }

  function renderProxies() {
    const { lists = [], max_lists: maxLists, working_count: workingCount } = state.proxies || {};
    const container = $("#proxies-lists");
    const focused = document.activeElement?.closest("#proxies-lists [data-proxy-action]")?.dataset;
    const message = state.proxies ? "No lists saved." : "Loading SOCKS lists…";
    container.replaceChildren(lists.length
      ? table(["List", "Entries", "Working", "Last checked", "Status", "Actions"], lists, proxyListCell)
      : el("p", state.proxyStatusError && !state.proxies ? "" : message, "empty"));
    $("#proxies-list-count").textContent = maxLists ? `${lists.length} / ${maxLists} lists` : "";
    $("#proxies-list-limit").textContent = "Delete a saved list to add another.";
    $("#proxies-status-error").textContent = state.proxyStatusError;
    const working = $("#proxies-working-count");
    working.replaceChildren(el("strong", countLabel.format(workingCount || 0)),
      workingCount === 1 ? " working proxy" : " working proxies");
    updateProxyControls();
    if (focused) {
      const replacement = [...container.querySelectorAll("[data-proxy-action]")].find((button) =>
        button.dataset.listId === focused.listId && button.dataset.proxyAction === focused.proxyAction);
      replacement?.focus({ preventScroll: true });
    }
  }

  async function changeProxies(action, body, { error = $("#proxies-error"), listId } = {}) {
    const user = state.me;
    if (state.proxyAction || user?.role !== "admin") return;
    state.proxyAction = action;
    error.textContent = "";
    invalidateResources("proxies");
    updateProxyControls();
    try {
      const payload = await body?.();
      if (user !== state.me) return;
      const result = action === "delete"
        ? await api(`${proxyEndpoint}/lists/${encodeURIComponent(listId)}`, { method: "DELETE" })
        : await api(`${proxyEndpoint}/${action}`, { method: "POST", body: payload });
      if (user !== state.me) return;
      if (action === "upload") {
        $("#proxy-upload-form").reset();
        const { id, filename, uploaded_at, total_lines, invalid_count } = result.list;
        const list = { id, filename, uploaded_at, total_lines, invalid_count, check: null, last_checked_at: null, working_count: null };
        state.proxies = { ...state.proxies, lists: [list, ...(state.proxies?.lists || [])] };
      } else if (action === "check") {
        const { id, list_id, status, total, checked, error } = result.check;
        state.proxies.lists = state.proxies.lists.map((list) => list.id === list_id
          ? { ...list, check: { id, list_id, status, total, checked, error } } : list);
      }
      return true;
    } catch (err) {
      if (user === state.me) error.textContent = err.message;
    } finally {
      if (user === state.me) {
        state.proxyAction = "";
        markForRender(renderProxies);
        if (state.view === "proxies") void refreshAndPoll(true);
      }
    }
  }

  const projectRenderers = [
    renderDashboard, renderScope, renderScopeHistory, renderScanModules, renderJobs, renderAssets,
    renderCandidates, renderAssetUrls, renderPorts, renderFindings,
  ];
  const projectPanels = [
    "dashboard-empty", "dashboard-metrics", "dashboard-asset-chart", "dashboard-jobs", "dashboard-availability",
    "dashboard-worker", "dashboard-http", "dashboard-ports", "dashboard-coverage",
    "scope-rules", "scope-history", "jobs-list", "asset-detail-content", "candidate-detail-content",
    "assets-inventory", "candidates-inventory", "assets-urls", "ports-inventory", "findings-summary", "findings-table",
  ];
  const sectionRenderers = {
    dashboard: [renderDashboard],
    scope: [renderScope, renderScopeHistory],
    scans: [renderScanModules, renderJobs],
    "assets/hosts": [renderAssets],
    "assets/candidates": [renderCandidates, renderProviderCatalog],
    "assets/urls": [renderAssetUrls],
    "assets/ports": [renderPorts],
    findings: [renderFindings],
    users: [renderUsers, renderAudit],
    proxies: [renderProxies],
    "settings/api": [renderSettingsProviders],
    "settings/wordlist": [renderSettingsWordlists],
  };
  const pendingRenders = new Set(Object.values(sectionRenderers).flat());

  function currentSection() {
    if (state.view === "assets") return `assets/${state.assetsTab}`;
    if (state.view === "settings") return `settings/${state.settingsTab}`;
    return state.view;
  }

  function markForRender(...renderers) {
    for (const render of renderers) pendingRenders.add(render);
    renderCurrent();
  }

  function renderCurrent() {
    if (!state.me || $("#app-view").hidden) return;
    for (const render of sectionRenderers[currentSection()] || []) {
      if (pendingRenders.delete(render)) render();
    }
  }

  const sectionLoaders = {
    projects: [loadProjectPage],
    dashboard: [loadDashboard],
    scope: [loadScope],
    scans: [loadTaskTypes, loadJobs, loadScope],
    "assets/hosts": [loadAssets],
    "assets/candidates": [loadCandidates, loadTaskTypes],
    "assets/urls": [loadAssetUrls],
    "assets/ports": [loadPorts],
    findings: [loadDashboard],
    users: [loadAdmin],
    proxies: [loadProxies],
    "settings/api": [loadSettingsProviders],
    "settings/wordlist": [loadTaskTypes],
  };

  async function refreshCurrent(force = false, loaders = sectionLoaders[currentSection()] || []) {
    const section = currentSection();
    const user = state.me;
    const projectId = state.projectId;
    if (!user) return;
    if (!projectId && state.view !== "projects" && !adminViews.has(state.view)) return;
    try {
      await Promise.all(loaders.map((load) => load(force)));
    } catch (error) {
      if (user === state.me && projectId === state.projectId && section === currentSection()) notice(error.message, "error");
    }
  }

  let pollTimer;
  let pollVersion = 0;

  function stopPolling() {
    clearTimeout(pollTimer);
    return ++pollVersion;
  }

  async function refreshAndPoll(force = false) {
    const version = stopPolling();
    await refreshCurrent(force);
    schedulePoll(version);
  }

  function schedulePoll(version) {
    if (version !== pollVersion || document.hidden || !state.me) return;
    if (state.view === "proxies") {
      pollTimer = setTimeout(async () => {
        await refreshCurrent(true);
        schedulePoll(version);
      }, state.proxies?.lists.some((list) => list.check?.status === "running") ? 1000 : dataMaxAge);
      return;
    }
    if (!state.projectId) return;
    if (state.view !== "dashboard" && state.view !== "scans") return;
    const dashboard = state.view === "dashboard";
    const jobs = dashboard ? state.dashboard?.jobs : state.jobs;
    const active = jobs?.some((job) => job.status === "queued" || job.status === "running");
    const loaders = dashboard ? [() => loadDashboard(true)] : [() => loadJobs(true), loadScope];
    pollTimer = setTimeout(async () => {
      await refreshCurrent(false, loaders);
      schedulePoll(version);
    }, active ? 5000 : dataMaxAge);
  }

  function invalidateJobResults() {
    invalidateResources("jobs", "dashboard", "assets", "asset-urls", "ports", "candidates");
  }

  function loadDashboard(force = false) {
    if (!state.projectId) return;
    return loadResource("dashboard", `/api/projects/${encodeURIComponent(state.projectId)}/dashboard`, (value) => {
      const previous = state.dashboard;
      state.dashboard = {
        dataStatus: value.data_status,
        metrics: value.metrics || {},
        severityCounts: value.severity_counts,
        findings: (value.findings || []).map(({ severity, rule_id, asset, title, last_seen }) => ({
          severity, rule_id, asset, title, last_seen,
        })),
        jobs: (value.jobs || []).map(({ id, task_type, status, result, finished_at, created_at }) => ({
          id, task_type, status, result: { engine: result?.engine, partial: result?.partial }, finished_at, created_at,
        })),
        worker: value.worker,
        availability: value.availability,
        http: (value.recent_http || []).map(({ url, source, observed_at, data }) => ({ url, source, observed_at, code: data?.status_code })),
        ports: (value.recent_ports || []).filter(({ data }) => data?.state === "open")
          .map(({ ip, data }) => ({ ip, port: data.port, status: data.state, service: data.service })),
        coverage: value.web_check_coverage || [],
      };
      markForRender(renderDashboard);
      if (!sameContent(previous?.severityCounts, state.dashboard.severityCounts) || !sameContent(previous?.findings, state.dashboard.findings)) {
        markForRender(renderFindings);
      }
    }, { force });
  }

  function loadScope(force = false) {
    if (!state.projectId || scopeHasChanges() || state.scopeSaving) return;
    return loadResource("scope", `/api/projects/${encodeURIComponent(state.projectId)}/scope`, (value) => {
      if (scopeHasChanges() || state.scopeSaving || (state.scope && value.scope.version < state.scope.version)) return;
      if (!sameContent(state.scope, value.scope)) {
        if (state.scope) invalidateCandidates();
        applyScope(value.scope);
        markForRender(renderScope);
        if (state.view === "scans") updateScanLaunch();
      }
      const history = value.history || [];
      if (!sameContent(state.scopeHistory, history)) {
        state.scopeHistory = history;
        markForRender(renderScopeHistory);
      }
    }, { force });
  }

  function applyScope(scope) {
    state.scope = scope;
    state.rules = (scope.rules || []).map((rule) => ({ ...rule }));
  }

  function invalidateCandidates() {
    invalidateResources("candidates");
    if (currentSection() === "assets/candidates") loadCandidates();
  }

  function scopeChanges() {
    const saved = state.scope?.rules || [];
    const savedKeys = new Set(saved.map(ruleKey));
    const draftKeys = new Set(state.rules.map(ruleKey));
    return {
      added: state.rules.filter((rule) => !savedKeys.has(ruleKey(rule))).length,
      removed: saved.filter((rule) => !draftKeys.has(ruleKey(rule))).length,
    };
  }

  function ruleKey(rule) {
    return JSON.stringify([rule.kind, rule.value, Boolean(rule.exclusion)]);
  }

  function sameRule(left, right) {
    return left.kind === right.kind && left.value === right.value && Boolean(left.exclusion) === Boolean(right.exclusion);
  }

  function scopeHasChanges() {
    const { added, removed } = scopeChanges();
    return added > 0 || removed > 0 || Boolean($("#scope-note").value.trim());
  }

  const scopeTypes = { exact_domain: "DNS Name", subdomain_tree: "DNS Name (including subdomains)", ip: "IP address", cidr: "Network" };
  const recordsObserver = new ResizeObserver(() => {
    const wrapper = $("#scope-rules .table-wrap");
    if (!wrapper) return;
    const rows = Array.from(wrapper.querySelectorAll("tbody tr")).slice(0, 5);
    const heading = wrapper.querySelector("thead");
    const headerHeight = getComputedStyle(heading).position === "absolute" ? 0 : heading.getBoundingClientRect().height;
    wrapper.style.maxHeight = `${headerHeight + rows.reduce((height, row) => height + row.getBoundingClientRect().height, 0) + 2}px`;
  });

  function loadJobs(force = false) {
    if (!state.projectId) return;
    const projectId = encodeURIComponent(state.projectId);
    return loadResource("jobs", `/api/projects/${projectId}/jobs?limit=100`, (value) => {
      const jobs = (value.items || []).map(jobHistoryItem);
      if (sameContent(state.jobs, jobs)) return;
      state.jobs = jobs;
      markForRender(renderJobs);
    }, { force });
  }

  function renderScope() {
    recordsObserver.disconnect();
    const rules = $("#scope-rules");
    clear(rules);
    const query = $("#scope-search").value.trim().toLocaleLowerCase();
    const filtered = state.rules.filter((rule) =>
      [scopeTypes[rule.kind], rule.value, rule.exclusion ? "exclude" : "allow"]
        .some((value) => value.toLocaleLowerCase().includes(query)));
    if (!state.projectId) {
      rules.appendChild(el("p", "Select a project to view its records.", "empty"));
    } else if (!state.scope) {
      rules.appendChild(el("p", "Loading records…", "muted"));
    } else if (!filtered.length) {
      rules.appendChild(el("p", query ? "No matching records." : "No records. Add an allowed record to get started.", "empty"));
    } else {
      const savedKeys = new Set(state.scope.rules.map(ruleKey));
      rules.appendChild(table(["Type", "Value", "Effect", ""], filtered, (rule, column) => {
        if (column === "Type") return scopeTypes[rule.kind];
        if (column === "Value") return rule.value;
        if (column === "Effect") return el("span", rule.exclusion ? "exclude" : "allow", rule.exclusion ? "badge bad" : "badge ok");
        const button = el("button", "−", "secondary record-remove");
        button.setAttribute("aria-label", `Remove ${rule.value}`);
        button.title = `Remove ${rule.value}`;
        button.type = "button";
        button.disabled = state.scopeSaving || state.me?.role === "viewer";
        button.addEventListener("click", () => {
          state.rules = state.rules.filter((item) => item !== rule);
          renderScope();
        });
        return button;
      }, (rule) => savedKeys.has(ruleKey(rule)) ? "" : "record-pending"));
    }
    const recordTable = rules.querySelector("table");
    if (recordTable) {
      rules.querySelector(".table-wrap").tabIndex = 0;
      recordsObserver.observe(recordTable);
    }
    updateScopeControls();
  }

  function renderScopeHistory() {
    const history = $("#scope-history");
    clear(history);
    if (!state.projectId) {
      history.appendChild(el("p", "No project selected.", "empty"));
    } else {
      history.appendChild(table(
        ["Version", "Status", "Created", "Note"],
        state.scopeHistory || [],
        (revision, column) => {
          const map = {
            Version: revision.version,
            Status: revision.status,
            Created: revision.created_at,
            Note: revision.note || "—",
          };
          return map[column] ?? "";
        },
      ));
    }
  }

  function jobHistoryItem(job) {
    const { id, task_type, status, finished_at, counters, error, archived, chain, chain_order, artifacts } = job;
    const { engine, partial, checked, found, unprocessed, rate_limit, checkpointed, errors, candidates } = job.result || {};
    const httpErrors = [];
    if (error || errors?.length) {
      for (const candidate of Array.isArray(candidates) ? candidates : []) {
        if (candidate?.http_enriched !== false) continue;
        for (const attempt of Array.isArray(candidate.http_errors) ? candidate.http_errors : []) {
          if (attempt?.url && attempt?.reason) httpErrors.push(`${attempt.url}: ${attempt.reason}`);
        }
      }
    }
    const portSummary = job.task_type === "tcp.connect" || job.result?.mode === "nmap_proxied"
      ? {
          open: job.result?.confirmed_ports?.length || 0,
          candidate: job.result?.candidate_ports?.length || 0,
          closed: Array.isArray(job.result?.closed_ports) ? job.result.closed_ports.length : null,
          proxyFailures: typeof job.result?.proxy_failures === "number" ? job.result.proxy_failures : null,
          attempts: typeof job.result?.attempts?.length === "number" ? job.result.attempts.length : null,
        }
      : null;
    return {
      id, task_type, status, finished_at, counters, error, archived, chain_order,
      chain: chain && { name: chain.name, status: chain.status },
      artifacts: artifacts?.map(({ kind, size, href }) => ({ kind, size, href })),
      result: { engine, partial, checked, foundCount: found?.length, unprocessed, rate_limit, checkpointed, errors },
      httpErrors,
      portSummary,
    };
  }

  const jobCards = new Map();
  const jobList = el("div", null, "job-list");

  function clearJobCards() {
    jobCards.clear();
    jobList.replaceChildren();
  }

  function renderJobs() {
    const node = $("#jobs-list");
    if (!state.jobs?.length) {
      clearJobCards();
      const message = !state.projectId ? "Select a project to view jobs."
        : state.jobs ? "No jobs yet. Submit one above." : "Loading jobs…";
      node.replaceChildren(el("p", message, "empty"));
      return;
    }
    const ids = new Set(state.jobs.map((job) => job.id));
    for (const [id, entry] of jobCards) {
      if (ids.has(id)) continue;
      entry.card.remove();
      jobCards.delete(id);
      state.jobErrorsOpen.delete(id);
    }
    state.jobs.forEach((job, index) => {
      let entry = jobCards.get(job.id);
      if (!entry || !sameContent(entry.job, job)) {
        const card = createJobCard(job);
        entry?.card.replaceWith(card);
        entry = { job, card };
        jobCards.set(job.id, entry);
      }
      if (jobList.children[index] !== entry.card) jobList.insertBefore(entry.card, jobList.children[index] || null);
    });
    if (jobList.parentElement !== node) node.replaceChildren(jobList);
  }

  function createJobCard(job) {
    const card = el("article", null, "job-card");
    const head = el("div", null, "job-head");
    const module = scanModules.find((item) => item.tasks.includes(job.task_type));
    const heading = el("div");
    if (module) heading.appendChild(el("p", module.title, "muted"));
    heading.appendChild(el("strong", job.task_type));
    const status = jobStatusBadge(job.status, job.result);
    append(head, heading, status);
    card.appendChild(head);
    if (job.finished_at) {
      card.appendChild(append(el("p", "Finished ", "muted"), displayTime(job.finished_at)));
    }
    const counters = job.counters || {};
    const details = el("dl", null, "job-counters");
    for (const [label, count] of [["Targets", counters.targets], ["Processed", counters.processed], ["Skipped", counters.skipped], ["Errors", counters.errors]]) {
      const counter = el("div", null, label === "Errors" && count > 0 ? "job-counter-errors" : "");
      details.appendChild(append(counter, el("dt", label), el("dd", countLabel.format(count || 0))));
    }
    card.appendChild(details);
    if (job.portSummary) {
      const summary = job.portSummary;
      const parts = [
        `Open ${countLabel.format(summary.open)}`,
        `Candidates ${countLabel.format(summary.candidate)}`,
      ];
      if (summary.closed !== null) parts.push(`Closed ${countLabel.format(summary.closed)}`);
      if (summary.proxyFailures !== null) parts.push(`Proxy failures ${countLabel.format(summary.proxyFailures)}`);
      if (summary.attempts !== null) parts.push(`Attempts ${countLabel.format(summary.attempts)}`);
      card.appendChild(el("p", `Ports: ${parts.join(" · ")}`, "muted"));
    }
    if (job.task_type === "dns.wordlist" && job.status === "queued") card.appendChild(el("p", "Wordlist waits for other checks to finish and for the single wordlist slot.", "muted"));
    if (job.result?.engine === "dnsx") {
      card.appendChild(el("p", `Checked ${countLabel.format(job.result.checked || 0)} · Found ${countLabel.format(job.result.foundCount || 0)} · Remaining ${countLabel.format(job.result.unprocessed || 0)} · DNS limit ${job.result.rate_limit}/s`, "muted"));
    }
    if (job.error || (Array.isArray(job.result?.errors) && job.result.errors.length)) {
      const diagnostics = el("details", null, "job-error-details");
      diagnostics.open = state.jobErrorsOpen.has(job.id);
      diagnostics.appendChild(el("summary", job.status === "failed" ? "Failure details" : "Error details"));
      const messages = Array.isArray(job.result?.errors) && job.result.errors.length ? job.result.errors : [job.error];
      for (const message of messages) diagnostics.appendChild(el("p", message, "job-error-message"));
      for (const message of job.httpErrors) diagnostics.appendChild(el("p", message, "job-error-message"));
      diagnostics.addEventListener("toggle", () => {
        if (!diagnostics.isConnected) return;
        if (diagnostics.open) state.jobErrorsOpen.add(job.id);
        else state.jobErrorsOpen.delete(job.id);
      });
      card.appendChild(diagnostics);
    }
    if (job.archived) card.appendChild(el("p", "Archived imported record; it is never executed.", "muted"));
    if (job.chain) card.appendChild(el("p", `Chain ${job.chain.name}: ${jobStatusLabel(job.chain.status)} · stage ${job.chain_order}`, "muted"));
    const actions = el("div", null, "button-row");
    if (job.status === "queued" || job.status === "running") {
      const cancel = el("button", "Cancel", "link");
      cancel.type = "button";
      cancel.addEventListener("click", async () => {
        const projectId = state.projectId;
        try {
          await api(`/api/jobs/${encodeURIComponent(job.id)}/cancel`, { method: "POST", body: {} });
          if (projectId === state.projectId) {
            invalidateJobResults();
            await refreshAndPoll();
          }
        } catch (error) { notice(error.message, "error"); }
      });
      actions.appendChild(cancel);
    }
    if (job.result?.engine === "dnsx" && job.result.checkpointed && !job.artifacts?.length) {
      const saved = el("a", "Download saved result", "link");
      saved.href = `/api/jobs/${encodeURIComponent(job.id)}/result`;
      actions.appendChild(saved);
    }
    if (job.artifacts?.length) {
      for (const artifact of job.artifacts) {
        const link = el("a", `${artifact.kind} (${artifact.size} B)`, "link");
        link.href = artifact.href;
        link.target = "_blank";
        link.rel = "noopener";
        actions.appendChild(link);
      }
    }
    if (actions.childElementCount) card.appendChild(actions);
    return card;
  }

  function statusClass(status) {
    if (status === "succeeded") return "ok";
    if (status === "partial" || status === "queued" || status === "running" || status === "pending_review") return "warn";
    if (status === "failed" || status === "cancelled" || status === "interrupted") return "bad";
    return "";
  }

  function jobStatusLabel(status) {
    return { succeeded: "Completed", partial: "Completed", failed: "Failed", cancelled: "Cancelled", interrupted: "Interrupted", queued: "Queued", running: "Running" }[status] || status;
  }

  function jobStatusBadge(status, result = {}) {
    if (result.engine === "dnsx" && result.partial && ["partial", "interrupted"].includes(status)) {
      const badge = el("span", "Incomplete", "badge warn");
      badge.title = "Verified results are saved. Some names remain unprocessed; see the wordlist progress and artifact.";
      return badge;
    }
    const badge = el("span", jobStatusLabel(status), `badge ${status === "partial" ? "ok" : statusClass(status)}`);
    if (status === "partial") badge.title = "Execution completed. Some checks reported errors; see the Errors counter and details in Job history.";
    return badge;
  }

  function renderMetric(label, count, tone) {
    return append(el("div", null, `metric tone-${tone}`),
      el("span", label, "metric-label"),
      el("span", countLabel.format(count), "metric-value"));
  }

  function renderAssetChart(data) {
    const values = assetMetrics.map(([, key]) => data[key] ?? 0);
    const peak = Math.max(5, ...values);
    const magnitude = 10 ** Math.floor(Math.log10(peak / 5));
    const step = magnitude * [1, 2, 5, 10].find((factor) => factor * magnitude * 5 >= peak);
    const ceiling = Math.ceil(peak / step) * step;
    const chart = el("div", null, "asset-chart");
    chart.style.setProperty("--asset-axis-width", `${countLabel.format(ceiling).length + 3}ch`);
    const axis = el("div", null, "asset-axis");
    axis.setAttribute("aria-hidden", "true");
    for (let tick = ceiling; tick >= 0; tick -= step) {
      axis.appendChild(el("span", countLabel.format(tick), "asset-tick"));
    }
    const columns = el("div", null, "asset-columns");
    assetMetrics.forEach(([label, key], index) => {
      const value = values[index];
      const column = el("div", null, `asset-column tone-${key}`);
      const bar = el("div", null, "asset-bar");
      bar.style.height = `${value / ceiling * 100}%`;
      bar.appendChild(el("span", countLabel.format(value), "asset-value"));
      append(columns, append(column, bar, el("span", label, "asset-label")));
    });
    return append(chart, axis, columns);
  }

  function renderDashboard() {
    const empty = $("#dashboard-empty");
    const content = $("#dashboard-content");
    if (!state.projectId) {
      empty.hidden = false;
      empty.replaceChildren(el("h2", "Choose a project"), el("p", "Use the project selector to see its jobs, assets and findings."));
      content.hidden = true;
      return;
    }
    if (!state.dashboard) {
      empty.hidden = false;
      empty.textContent = "Loading dashboard…";
      content.hidden = true;
      return;
    }
    const dashboard = state.dashboard;
    empty.hidden = dashboard.dataStatus !== "empty";
    if (dashboard.dataStatus === "empty") {
      renderPanel("dashboard-empty", [state.projectId, dashboard.dataStatus], () => [
        el("h2", "No observations yet"), el("p", "Approve the project scope and run a scan to see results here."),
      ]);
      content.hidden = true;
      return;
    }
    content.hidden = false;
    const metrics = dashboard.metrics;
    renderPanel("dashboard-metrics", [dashboard.dataStatus, ...dashboardMetrics.map(([, key]) => metrics[key])], () => {
      const children = dashboardMetrics.map(([label, key]) => renderMetric(label, metrics[key] ?? 0, key));
      if (dashboard.dataStatus === "partial") children.push(el("p", "Some checks did not return data. Review error details in Job history.", "warn-text"));
      return children;
    });
    renderPanel("dashboard-asset-chart", assetMetrics.map(([, key]) => metrics[key]), () => [renderAssetChart(metrics)]);

    renderPanel("dashboard-jobs", dashboard.jobs, () => [table(["Task", "Status", "Finished"], dashboard.jobs, (job, column) => {
      if (column === "Task") return job.task_type;
      if (column === "Status") return jobStatusBadge(job.status, job.result);
      return job.finished_at || job.created_at;
    })]);

    const worker = dashboard.worker || { state: "unknown" };
    renderPanel("dashboard-worker", worker.state, () => [
      el("span", `Worker: ${worker.state}`, worker.state === "ready" ? "badge ok" : "badge warn"),
    ]);
    const unavailable = dashboard.availability?.unavailable || [];
    const errors = dashboard.availability?.recent_source_errors || {};
    renderPanel("dashboard-availability", [worker.last_heartbeat, unavailable, errors], () => {
      const children = [];
      if (worker.last_heartbeat) children.push(el("p", `Last heartbeat ${worker.last_heartbeat}`, "worker-heartbeat muted"));
      if (!unavailable.length && !Object.keys(errors).length) {
        children.push(el("p", "All configured task types and sources are available.", "muted"));
      } else {
        const items = unavailable.map((item) => ({ "Source": item.task_type, "Reason": item.reason }));
        for (const [task, reason] of Object.entries(errors)) items.push({ "Source": task, "Reason": reason });
        children.push(table(["Source", "Reason"], items));
      }
      return children;
    });

    renderPanel("dashboard-http", dashboard.http, () => [table(["URL", "HTTP status", "Source", "Observed"], dashboard.http, (row, column) => {
      if (column === "HTTP status") {
        const code = row.code;
        return code ? el("span", code, `badge ${code >= 500 ? "bad" : code >= 400 ? "warn" : "ok"}`) : "";
      }
      if (column === "Source") return row.source;
      if (column === "Observed") return row.observed_at;
      return row.url;
    })]);

    renderPanel("dashboard-ports", dashboard.ports, () => [dashboard.ports.length
      ? table(["IP", "Port", "State", "Service"], dashboard.ports, (row, column) => {
          if (column === "IP") return row.ip;
          if (column === "Port") return row.port;
          if (column === "State") return portBadge(row.status);
          return row.service;
        })
      : el("p", "No open ports.", "empty")]);

    renderPanel("dashboard-coverage", dashboard.coverage, () => [table(["Rule", "Version", "Severity", "Evaluated", "Findings", "Not applicable"], dashboard.coverage, (row, column) => {
      const map = {
        Rule: row.id, Version: row.version, Severity: row.severity,
        Evaluated: row.evaluated, Findings: row.findings, "Not applicable": row.not_applicable,
      };
      return map[column] ?? "";
    })]);
  }

  const panelData = new WeakMap();

  function renderPanel(id, data, children) {
    const node = document.getElementById(id);
    if (!sameContent(panelData.get(node), data)) node.replaceChildren(...children());
    panelData.set(node, data);
  }

  function loadAssets(force = false) {
    if (!state.projectId) return;
    clearTimeout(assetsSearchTimer);
    const params = new URLSearchParams({ q: state.assetsQuery, offset: state.assetsOffset });
    if (state.assetFilters.technology) params.set("technology", state.assetFilters.technology);
    if (state.assetFilters.provider) params.set("provider", state.assetFilters.provider);
    if (state.assetFilters.category) params.set("category", state.assetFilters.category);
    return loadResource("assets", `/api/projects/${encodeURIComponent(state.projectId)}/assets?${params}`, (value) => {
      state.assetsOffset = value.offset;
      if (!sameContent(state.assets, value)) {
        state.assets = value;
        markForRender(renderAssets);
      }
    }, {
      force,
      onStart() {
        $("#assets-error").textContent = "";
        state.assetsLoading = true;
        updateAssetsStatus();
      },
      onError(error) { $("#assets-error").textContent = error.message; },
      onFinish() {
        state.assetsLoading = false;
        if (!state.assets) markForRender(renderAssets);
        updateAssetsStatus();
      },
    });
  }

  function renderAssets() {
    const node = $("#assets-inventory");
    clear(node);
    const data = state.assets;
    $("#assets-search").disabled = !state.projectId;
    if (!state.projectId) node.appendChild(el("p", "Select a project.", "empty"));
    else if (!data) node.appendChild(el("p", $("#assets-error").textContent ? "No asset data available." : "Loading assets…", "empty"));
    else node.appendChild(table(["Hosts", "IP addresses", "Groups", "Confidence / interest", "Last seen", "Actions"], data?.items || [], (row, column) => {
      if (column === "Hosts") return row.host;
      if (column === "IP addresses") {
        const addresses = el("div");
        for (const ip of row.ips) addresses.appendChild(el("div", ip));
        return addresses;
      }
      if (column === "Groups") return (row.groups || []).join(", ") || "unknown";
      if (column === "Confidence / interest") return row.confidence
        ? `${row.confidence} / ${row.interest || "unknown"}` : "unknown";
      if (column === "Last seen") return row.last_seen;
      const wrap = el("div", null, "button-row");
      const details = el("button", "Details", "link");
      details.type = "button";
      details.addEventListener("click", () => openAssetDetail(row.id));
      const button = el("button", "×", "icon-button asset-delete");
      button.type = "button";
      const label = row.host || row.ips.join(", ");
      button.setAttribute("aria-label", `Delete ${label}`);
      button.title = state.me?.role === "viewer" ? "Analyst permission required" : `Delete ${label}`;
      button.disabled = state.me?.role === "viewer" || state.assetDeleting;
      button.addEventListener("click", () => {
        state.deleteAsset = { ...row, projectId: state.projectId };
        $("#delete-asset-error").textContent = "";
        $("#delete-asset-description").textContent = row.kind === "host"
          ? `Delete ${label}, its URL records, observations and findings from this project? IP address records will be kept, including shared IPs. Job history and evidence files remain. Future scans may discover this host again.`
          : `Delete ${label} and its observations and findings from this project? Job history and evidence files remain. Future scans may discover this IP again.`;
        $("#delete-asset-dialog").showModal();
      });
      append(wrap, details, button);
      return wrap;
    }));
    updateAssetsStatus();
  }

  function updateAssetsStatus() {
    const total = state.assets?.total || 0;
    const offset = state.assets?.offset || 0;
    const disabled = !state.assets || state.assetsLoading || Boolean($("#assets-error").textContent);
    $("#assets-inventory").setAttribute("aria-busy", String(state.assetsLoading));
    $("#assets-previous").disabled = disabled || offset === 0;
    $("#assets-next").disabled = disabled || offset + 10 >= total;
    $("#assets-page-status").textContent = state.assetsLoading ? "Loading…" : total
      ? `${offset + 1}–${Math.min(offset + 10, total)} of ${total} · Page ${offset / 10 + 1} of ${Math.ceil(total / 10)}` : "0 records";
    for (const format of ["txt", "csv"]) $("#assets-export-" + format).disabled = disabled || total === 0;
  }

  function renderAssetUrls() {
    const urls = $("#assets-urls");
    if (state.projectId && !state.assetUrls) {
      urls.replaceChildren(el("p", "Loading URLs…", "empty"));
      return;
    }
    urls.replaceChildren(table(["Value", "Last seen"], state.assetUrls || [], (row, column) => column === "Value" ? row.value : row.last_seen));
  }

  function loadAssetUrls(force = false) {
    if (!state.projectId) return;
    return loadResource("asset-urls", `/api/projects/${encodeURIComponent(state.projectId)}/assets/urls`, (value) => {
      if (sameContent(state.assetUrls, value.items)) return;
      state.assetUrls = value.items;
      markForRender(renderAssetUrls);
    }, { force });
  }

  function portBadge(status) {
    return el("span", status, status === "open" ? "badge ok" : status === "candidate" ? "badge warn" : "badge");
  }

  function loadPorts(force = false) {
    if (!state.projectId) return;
    const params = new URLSearchParams({ status: $("#ports-status").value, offset: state.portsOffset });
    return loadResource("ports", `/api/projects/${encodeURIComponent(state.projectId)}/assets/ports?${params}`, (page) => {
      if (page.offset && !page.items.length) {
        state.portsOffset = Math.floor(Math.max(0, page.total - 1) / page.limit) * page.limit;
        return loadPorts();
      }
      if (sameContent(state.ports, page)) return;
      state.ports = page;
      markForRender(renderPorts);
    }, {
      force,
      onStart() {
        $("#ports-error").textContent = "";
        state.portsLoading = true;
        updatePortsStatus();
      },
      onError(error) {
        $("#ports-error").textContent = error.message;
        state.ports = null;
        markForRender(renderPorts);
      },
      onFinish() {
        state.portsLoading = false;
        updatePortsStatus();
      },
    });
  }

  function portPageLabel({ offset, limit, total }) {
    return total ? `${offset + 1}–${Math.min(offset + limit, total)} of ${total}` : "0 records";
  }

  function updatePortsStatus() {
    const page = state.ports;
    const disabled = !page || state.portsLoading;
    $("#ports-inventory").setAttribute("aria-busy", String(state.portsLoading));
    $("#ports-previous").disabled = disabled || page.offset === 0;
    $("#ports-next").disabled = disabled || page.offset + page.limit >= page.total;
    $("#ports-page-status").textContent = state.portsLoading ? "Loading…" : page ? portPageLabel(page) : "";
  }

  function renderPorts() {
    const node = $("#ports-inventory");
    const page = state.ports;
    $("#ports-status").disabled = !state.projectId;
    updatePortsStatus();
    if (!state.projectId) return node.replaceChildren(el("p", "Select a project.", "empty"));
    if (!page) return node.replaceChildren(el("p", $("#ports-error").textContent ? "" : "Loading ports…", "empty"));
    if (!page.items.length) {
      const status = $("#ports-status").value;
      return node.replaceChildren(el("p", status ? `No ports with status ${status}.` : "No port scans recorded.", "empty"));
    }
    node.replaceChildren(table(["IP address", "Port", "Status", "Last scan", "Scans", "Times open", "Actions"], page.items, (row, column) => {
      if (column === "IP address") return row.ip;
      if (column === "Port") return row.data.port;
      if (column === "Status") return portBadge(row.status);
      if (column === "Last scan") return row.observed_at;
      if (column === "Scans") return row.scans;
      if (column === "Times open") return row.open_count;
      const details = el("button", "Details", "link");
      details.type = "button";
      details.setAttribute("aria-label", `Details for ${row.ip} port ${row.data.port}`);
      details.addEventListener("click", () => openPortHistory(row.ip, row.data.port));
      return details;
    }));
  }

  function portScanDetails({ status, data }) {
    const cell = el("div");
    const notes = [];
    if (data.state !== status) notes.push(data.state);
    if (data.duration_ms != null) notes.push(`${data.duration_ms} ms`);
    if (data.service) notes.push([data.service, data.product, data.version].filter(Boolean).join(" "));
    if (data.via_proxy) notes.push(`Via ${data.via_proxy}`);
    if (data.proxy_source) notes.push(`SOCKS (${data.proxy_source})`);
    if (data.open_votes != null || data.votes != null) notes.push(`${data.open_votes ?? data.votes} successful`);
    if (data.closed_votes != null) notes.push(`${data.closed_votes} refused`);
    if (data.proxy_failures != null) notes.push(`${data.proxy_failures} proxy errors`);
    if (typeof data.attempts === "number") notes.push(`${data.attempts} attempts`);
    if (data.verification) notes.push(`Second pass: ${data.verification.open_votes} of ${data.verification.confirmations} required confirmations`);
    if (data.imported) notes.push("Imported");
    notes.push(data.closed_basis?.replaceAll("_", " "), data.reason, data.error);
    cell.textContent = notes.filter(Boolean).join(" · ");
    if (Array.isArray(data.attempts) && data.attempts.length) {
      const details = el("details", null, "port-attempts");
      const list = el("ul");
      for (const attempt of data.attempts) {
        list.appendChild(el("li", [`Pass ${attempt.stage}`, attempt.proxy, attempt.outcome, attempt.error].filter(Boolean).join(" · ")));
      }
      append(details, el("summary", `Connection attempts (${data.attempts.length})`), list);
      cell.appendChild(details);
    }
    return cell.hasChildNodes() ? cell : "—";
  }

  function openPortHistory(ip, port, offset = 0) {
    const params = new URLSearchParams({ ip, port, offset });
    const title = `${ip.includes(":") ? `[${ip}]` : ip}:${port} / TCP`;
    return showAssetDetail(title, `ports/history?${params}`, (page) => {
      const content = $("#asset-detail-content");
      const summary = el("p", `Scans: ${page.total} · Times open: ${page.open_count}`);
      const history = table(["Time", "Status", "Source", "Result"], page.items, (row, column) => {
        if (column === "Time") return row.observed_at;
        if (column === "Status") return portBadge(row.status);
        if (column === "Source") return row.source;
        return portScanDetails(row);
      });
      content.replaceChildren(summary, el("h3", "Scan history"), history);
      if (page.total <= page.limit) return;
      const nav = el("nav", null, "assets-pagination");
      nav.setAttribute("aria-label", "Scan history pages");
      const previous = el("button", "Previous");
      const next = el("button", "Next");
      previous.disabled = page.offset === 0;
      next.disabled = page.offset + page.limit >= page.total;
      previous.addEventListener("click", () => openPortHistory(ip, port, page.offset - page.limit));
      next.addEventListener("click", () => openPortHistory(ip, port, page.offset + page.limit));
      append(nav, previous, el("span", portPageLabel(page)), next);
      content.appendChild(nav);
    });
  }

  async function downloadAssets(format) {
    if (!requireProject()) return;
    const projectId = state.projectId;
    const name = state.project?.name || "project";
    try {
      const params = new URLSearchParams({ q: state.assetsQuery });
      if (state.assetFilters.technology) params.set("technology", state.assetFilters.technology);
      if (state.assetFilters.provider) params.set("provider", state.assetFilters.provider);
      if (state.assetFilters.category) params.set("category", state.assetFilters.category);
      const blob = await apiBytes(`/api/projects/${encodeURIComponent(projectId)}/assets/export/${format}?${params}`);
      const url = URL.createObjectURL(blob);
      const link = el("a");
      link.href = url;
      link.download = `${name}-assets.${format}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      notice(`Exported ${format.toUpperCase()} assets.`, "info");
    } catch (error) { notice(error.message, "error"); }
  }

  async function downloadCandidates(format) {
    if (!requireProject()) return;
    const projectId = state.projectId;
    const name = state.project?.name || "project";
    try {
      const params = new URLSearchParams({ q: state.candidatesQuery });
      for (const [key, value] of Object.entries(state.candidateFilters)) if (value) params.set(key, value);
      const blob = await apiBytes(`/api/projects/${encodeURIComponent(projectId)}/discovery/export/${format}?${params}`);
      const url = URL.createObjectURL(blob);
      const link = el("a");
      link.href = url;
      link.download = `${name}-candidates.${format}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      notice(`Exported ${format.toUpperCase()} candidates.`, "info");
    } catch (error) { notice(error.message, "error"); }
  }

  async function addCandidateToScope() {
    const host = $("#candidate-add-scope").dataset.host || "";
    if (!requireProject() || !host || state.scopeSaving || state.me?.role === "viewer") return;
    if ($("#candidate-detail-dialog").dataset.projectId !== state.projectId) {
      notice("The selected project changed. Reopen the candidate from the current project.", "error");
      return;
    }
    const projectId = state.projectId;
    const request = state.candidateDetailRequest;
    if (!state.scope) {
      try { await loadScope(); } catch (error) { notice(error.message, "error"); return; }
    }
    if (projectId !== state.projectId || request !== state.candidateDetailRequest
      || !$("#candidate-detail-dialog").open || !state.scope || state.scopeSaving) return;
    if (state.rules.some((rule) => rule.kind === "exact_domain" && rule.value === host && !rule.exclusion)) {
      notice(`${host} is already in the Scope editor.`, "info");
      return;
    }
    // This only edits the unsaved Scope draft; saving and approval stay explicit.
    state.rules.push({ kind: "exact_domain", value: host, exclusion: false, verified: true });
    $("#candidate-detail-dialog").close();
    location.hash = "#scope";
    markForRender(renderScope);
    notice(`${host} was added to the Scope editor. Review and save the revision to approve it.`, "info");
  }

  function loadCandidates(force = false) {
    if (!state.projectId) return;
    clearTimeout(candidatesSearchTimer);
    const params = new URLSearchParams({ q: state.candidatesQuery, offset: state.candidatesOffset, limit: 10 });
    for (const [key, value] of Object.entries(state.candidateFilters)) if (value) params.set(key, value);
    return loadResource("candidates", `/api/projects/${encodeURIComponent(state.projectId)}/discovery/candidates?${params}`, (value) => {
      state.candidatesOffset = value.offset;
      if (!sameContent(state.candidates, value)) {
        state.candidates = value;
        markForRender(renderCandidates);
      }
    }, {
      force,
      onStart() {
        $("#candidates-error").textContent = "";
        state.candidatesLoading = true;
        updateCandidatesStatus();
      },
      onError(error) { $("#candidates-error").textContent = error.message; },
      onFinish() {
        state.candidatesLoading = false;
        if (!state.candidates) markForRender(renderCandidates);
        updateCandidatesStatus();
      },
    });
  }

  function renderProviderCatalog() {
    const node = $("#provider-catalog");
    if (!node) return;
    const providers = state.providers || {};
    const parts = [];
    for (const [name, provider] of Object.entries(providers)) {
      if (!provider) continue;
      const stateLabel = provider.configured ? "configured" : "not configured";
      const mode = provider.mode ? ` (${provider.mode})` : "";
      parts.push(`${name.replaceAll("_", " ")}: ${stateLabel}${mode}`);
    }
    node.textContent = parts.length ? `Provider integration: ${parts.join(" · ")}` : "";
  }

  function renderCandidates() {
    const node = $("#candidates-inventory");
    clear(node);
    const data = state.candidates;
    if (!state.projectId) node.appendChild(el("p", "Select a project.", "empty"));
    else if (!data) node.appendChild(el("p", $("#candidates-error").textContent ? "No candidate data available." : "Loading candidates…", "empty"));
    else if (!data?.items?.length) {
      node.appendChild(el("p", "No candidates match these filters yet. Run Asset Discovery from Scans using this project's Assets.", "empty"));
    } else {
      node.appendChild(table(["Host", "Sources", "DNS", "IP match", "Scope", "Confidence / interest", "Last seen", "Details"], data.items, (row, column) => {
        if (column === "Host") return row.hostname;
        if (column === "Sources") return (row.sources || []).join(", ");
        if (column === "DNS") return row.dns_status;
        if (column === "IP match") return row.ip_match;
        if (column === "Scope") return row.current_scope_status === row.scope_status_at_check
          ? row.current_scope_status
          : `${row.current_scope_status} (checked as ${row.scope_status_at_check})`;
        if (column === "Confidence / interest") return `${row.confidence || "unknown"} / ${row.interest || "unknown"}`;
        if (column === "Last seen") return row.last_seen;
        const button = el("button", "Details", "link");
        button.type = "button";
        button.addEventListener("click", () => openCandidateDetail(row.id));
        return button;
      }));
    }
    updateCandidatesStatus();
  }

  function updateCandidatesStatus() {
    const total = state.candidates?.total || 0;
    const offset = state.candidates?.offset || 0;
    const disabled = !state.candidates || state.candidatesLoading || Boolean($("#candidates-error").textContent);
    $("#candidates-inventory").setAttribute("aria-busy", String(state.candidatesLoading));
    $("#candidates-previous").disabled = disabled || offset === 0;
    $("#candidates-next").disabled = disabled || offset + 10 >= total;
    $("#candidates-page-status").textContent = state.candidatesLoading ? "Loading…" : total
      ? `${offset + 1}–${Math.min(offset + 10, total)} of ${total}` : "0 candidates";
    for (const format of ["json", "csv"]) $("#candidates-export-" + format).disabled = disabled || total === 0;
  }

  async function openCandidateDetail(candidateId) {
    if (!state.projectId) return;
    const projectId = state.projectId;
    const request = ++state.candidateDetailRequest;
    $("#candidate-add-scope").disabled = true;
    $("#candidate-add-scope").dataset.host = "";
    $("#candidate-detail-error").textContent = "";
    $("#candidate-detail-content").replaceChildren(el("p", "Loading candidate details…", "empty"));
    $("#candidate-detail-dialog").dataset.projectId = projectId;
    $("#candidate-detail-dialog").showModal();
    try {
      const value = await api(`/api/projects/${encodeURIComponent(projectId)}/discovery/candidates/${encodeURIComponent(candidateId)}`);
      if (projectId !== state.projectId || request !== state.candidateDetailRequest || !$("#candidate-detail-dialog").open) return;
      state.candidateDetail = value.candidate;
      renderCandidateDetail(value.candidate);
    } catch (error) {
      if (projectId === state.projectId && request === state.candidateDetailRequest) $("#candidate-detail-error").textContent = error.message;
    }
  }

  function renderCandidateDetail(candidate) {
    const content = $("#candidate-detail-content");
    clear(content);
    $("#candidate-detail-title").textContent = candidate.hostname || "Candidate";
    const summary = el("div", null, "details-grid");
    const fields = {
      "DNS status": candidate.dns_status,
      "Source IP match": candidate.ip_match,
      "Scope at check": candidate.scope_status_at_check,
      "Current Scope": candidate.current_scope_status,
      "Addresses": (candidate.addresses || []).join(", ") || "none",
      "Sources": (candidate.sources || []).join(", "),
      "First seen": candidate.first_seen,
      "Last checked": candidate.last_checked_at || "not checked",
    };
    for (const [label, value] of Object.entries(fields)) {
      summary.appendChild(el("span", label, "muted"));
      summary.appendChild(el("strong", value || "unknown"));
    }
    content.appendChild(summary);
    const classification = candidate.classification;
    if (classification) {
      content.appendChild(el("h3", "Classification"));
      content.appendChild(el("p", `Confidence ${classification.confidence} · interest ${classification.interest} · groups ${(classification.groups || []).join(", ")} · categories ${(classification.categories || []).join(", ")}`));
      const reasons = (classification.reasons || []).map((reason) => `${reason.claim}: ${reason.basis}`);
      if (reasons.length) content.appendChild(el("ul", null, "details-list")).append(...reasons.map((reason) => el("li", reason)));
    }
    if (candidate.enrichment) {
      content.appendChild(el("h3", "Latest enrichment"));
      content.appendChild(el("p", `Saved ${candidate.enrichment.created_at} · format ${candidate.enrichment.format_version}`));
    }
    content.appendChild(el("h3", "Evidence history"));
    const evidence = candidate.evidence || [];
    if (!evidence.length) content.appendChild(el("p", "No evidence stored.", "empty"));
    for (const item of evidence) {
      const box = el("article", null, "evidence-row");
      box.appendChild(el("strong", `${item.source} · ${item.data_type} · ${item.observed_at}`));
      box.appendChild(el("p", `${item.dns_status || "no DNS status"} · IP match ${item.ip_match || "unknown"} · source IP ${item.source_ip || "n/a"}${item.reason ? ` · ${item.reason}` : ""}${item.error ? ` · ${item.error}` : ""}`, "muted"));
      if (item.details && Object.keys(item.details).length) {
        const pre = el("pre", JSON.stringify(item.details, null, 2), "details-json");
        const raw = el("details");
        append(raw, el("summary", "Raw evidence"), pre);
        box.appendChild(raw);
      }
      content.appendChild(box);
    }
    const add = $("#candidate-add-scope");
    add.disabled = state.me?.role === "viewer" || candidate.current_scope_status === "allowed";
    add.title = add.disabled ? "Already in Scope or Analyst permission required" : "Add this name to the Scope editor without saving";
    add.dataset.host = candidate.hostname || "";
  }

  function openAssetDetail(assetId) {
    return showAssetDetail("Asset details", encodeURIComponent(assetId), (value) => renderAssetDetail(value.asset));
  }

  async function showAssetDetail(title, path, render) {
    if (!state.projectId) return;
    const projectId = state.projectId;
    const request = ++state.assetDetailRequest;
    $("#asset-detail-title").textContent = title;
    $("#asset-detail-error").textContent = "";
    $("#asset-detail-content").replaceChildren(el("p", "Loading asset details…", "empty"));
    const dialog = $("#asset-detail-dialog");
    if (!dialog.open) dialog.showModal();
    else $("#close-asset-detail").focus();
    dialog.scrollTop = 0;
    try {
      const value = await api(`/api/projects/${encodeURIComponent(projectId)}/assets/${path}`);
      if (projectId !== state.projectId || request !== state.assetDetailRequest || !$("#asset-detail-dialog").open) return;
      render(value);
    } catch (error) {
      if (projectId === state.projectId && request === state.assetDetailRequest) {
        clear($("#asset-detail-content"));
        $("#asset-detail-error").textContent = error.message;
      }
    }
  }

  function renderAssetDetail(asset) {
    const content = $("#asset-detail-content");
    clear(content);
    $("#asset-detail-title").textContent = asset.value || "Asset details";
    content.appendChild(el("p", `${asset.kind} · first seen ${asset.first_seen} · last seen ${asset.last_seen}`, "muted"));
    const addresses = asset.addresses || asset.enrichment?.data?.dns?.addresses || asset.candidate?.addresses || [];
    if (addresses.length) content.appendChild(el("p", `IP addresses: ${addresses.join(", ")}`));
    if (asset.sources?.length) content.appendChild(el("p", `Sources: ${asset.sources.join(", ")}`, "muted"));
    const classification = asset.classification;
    if (classification) {
      content.appendChild(el("h3", "Classification"));
      content.appendChild(el("p", `Confidence ${classification.confidence} · interest ${classification.interest}`));
      content.appendChild(el("p", `Groups: ${(classification.groups || []).join(", ") || "unknown"}`));
      content.appendChild(el("p", `Categories: ${(classification.categories || []).join(", ") || "none"}`));
      const reasons = classification.reasons || [];
      if (reasons.length) content.appendChild(el("ul", null, "details-list")).append(...reasons.map((reason) => el("li", `${reason.claim}: ${reason.basis}`)));
      const hints = (classification.surface_hints || []).filter((hint) => !["unknown", "address-range", "asn-operator"].includes(hint.kind));
      if (hints.length) {
        content.appendChild(el("h3", "Platform and service evidence"));
        content.appendChild(el("ul", null, "details-list")).append(...hints.map((hint) => el("li", `${hint.name} · ${hint.basis}`)));
      }
    }
    const technologies = asset.technologies || [];
    if (technologies.length) content.appendChild(el("h3", "Detected technologies"));
    for (const tech of technologies) {
      content.appendChild(el("p", `${tech.name}${tech.versions?.length ? " · " + tech.versions.join(", ") : tech.version ? " · " + tech.version : ""}`));
      const evidence = tech.evidence || [];
      if (Array.isArray(evidence) && evidence.length) content.appendChild(el("ul", null, "details-list")).append(...evidence.map((item) => el("li", `${item.source}: ${item.evidence}`)));
    }
    if ((asset.dns || []).length) content.appendChild(el("h3", "DNS"));
    if ((asset.dns || []).length) content.appendChild(table(["Source", "Type", "Value", "Observed"], asset.dns || [], (row, column) => column === "Source" ? row.source : column === "Type" ? row.data?.record_type || row.kind : column === "Value" ? row.data?.value || row.data?.name || "" : row.observed_at));
    if ((asset.http || []).length) content.appendChild(el("h3", "HTTP services"));
    if ((asset.http || []).length) content.appendChild(table(["URL", "Status", "Title", "Server"], asset.http || [], (row, column) => {
      const data = row.data || {};
      return column === "URL" ? data.url : column === "Status" ? data.status_code : column === "Title" ? data.title : data.server;
    }));
    if (asset.ports?.confirmed?.length || asset.ports?.passive_reported?.length || asset.services?.length) {
      content.appendChild(el("h3", "Ports"));
      content.appendChild(el("p", `Confirmed: ${(asset.ports?.confirmed || []).length} · passive reported: ${(asset.ports?.passive_reported || []).join(", ") || "none"}`));
    }
    if (asset.ports?.confirmed?.length) content.appendChild(table(["IP address", "Port", "State"], asset.ports.confirmed, (row, column) => column === "IP address" ? row.asset : column === "Port" ? row.data?.port : row.data?.state));
    if (asset.services?.length) content.appendChild(table(["Port", "Service", "Product", "Version"], asset.services, (row, column) => row.data?.[column.toLowerCase()]));
    const attributions = asset.network?.attributions || [];
    if (attributions.length) {
      content.appendChild(el("h3", "IP attribution"));
      content.appendChild(table(["IP address", "Role", "Organization", "Network / ASN", "Source"], attributions, (row, column) => {
        if (column === "IP address") return row.ip;
        if (column === "Role") return row.kind === "address-range" ? "Address range" : "ASN operator";
        if (column === "Organization") return row.organization || row.provider || "unknown";
        if (column === "Network / ASN") return row.network || (row.asn ? `AS${row.asn}` : "—");
        return row.source;
      }));
    } else if (asset.network?.organization || asset.network?.asn || asset.network?.country) {
      content.appendChild(el("h3", "Network"));
      content.appendChild(el("p", `ASN organization: ${asset.network?.organization || "unknown"} · ASN: ${asset.network?.asn || "unknown"} · country: ${asset.network?.country || "unknown"}`));
    }
    if (!classification && !technologies.length && !asset.http?.length && !asset.dns?.length && !asset.services?.length) {
      content.appendChild(el("p", "No enrichment stored yet. Run Asset Discovery to collect and classify information about this Asset.", "muted"));
    }
    if (asset.candidate) {
      content.appendChild(el("h3", "Provenance"));
      content.appendChild(el("p", `Candidate ${asset.candidate.hostname} · DNS ${asset.candidate.dns_status} · IP match ${asset.candidate.ip_match} · sources ${(asset.candidate.sources || []).join(", ")}`));
    }
  }

  function renderFindings() {
    const summary = $("#findings-summary");
    const node = $("#findings-table");
    if (!state.dashboard) {
      summary.replaceChildren();
      node.replaceChildren(el("p", state.projectId ? "Loading findings…" : "Select a project.", "empty"));
      return;
    }
    const counts = state.dashboard.severityCounts || {};
    const severities = ["critical", "high", "medium", "low", "info", "unknown"];
    summary.replaceChildren(...severities.map((severity) => renderMetric(severity, counts[severity] || 0, severity)));
    node.replaceChildren(table(["Severity", "Rule", "Asset", "Title", "Last seen"], state.dashboard.findings, (row, column) => {
      const map = { Severity: row.severity, Rule: row.rule_id, Asset: row.asset, Title: row.title, "Last seen": row.last_seen };
      return map[column] ?? "";
    }));
  }

  function loadAdmin(force = false) {
    if (state.me?.role !== "admin") return;
    return Promise.all([
      loadResource("users", "/api/users?limit=200", (value) => {
        const users = value.items || [];
        if (sameContent(state.users, users)) return;
        state.users = users;
        markForRender(renderUsers);
      }, { force }),
      loadResource("audit", "/api/audit?limit=100", (value) => {
        const audit = value.items || [];
        if (sameContent(state.audit, audit)) return;
        state.audit = audit;
        markForRender(renderAudit);
      }, { force }),
    ]);
  }

  function reloadAdmin() {
    invalidateResources("users", "audit");
    return loadAdmin();
  }

  function renderUsers() {
    const node = $("#users-list");
    if (!state.users) {
      node.replaceChildren(el("p", "Loading users…", "muted"));
      return;
    }
    node.replaceChildren(table(["Username", "Role", "Active", "Created", "Actions"], state.users, (user, column) => {
      if (column === "Role") return user.role;
      if (column === "Active") return user.is_active ? "yes" : "no";
      if (column === "Created") return user.created_at;
      if (column === "Actions") {
        const wrap = el("div", null, "button-row");
        const toggle = el("button", user.is_active ? "Deactivate" : "Activate", "link");
        toggle.type = "button";
        toggle.addEventListener("click", async () => {
          try {
            await api(`/api/users/${encodeURIComponent(user.id)}`, { method: "PATCH", body: { is_active: !user.is_active } });
            await reloadAdmin();
          } catch (error) { $("#user-error").textContent = error.message; }
        });
        const promote = el("button", user.role === "admin" ? "Make viewer" : "Make admin", "link");
        promote.type = "button";
        promote.addEventListener("click", async () => {
          try {
            await api(`/api/users/${encodeURIComponent(user.id)}`, { method: "PATCH", body: { role: user.role === "admin" ? "viewer" : "admin" } });
            await reloadAdmin();
          } catch (error) { $("#user-error").textContent = error.message; }
        });
        append(wrap, toggle, promote);
        return wrap;
      }
      return user[column.toLowerCase()] ?? "";
    }));
  }

  function renderAudit() {
    const auditNode = $("#audit-list");
    if (!state.audit) {
      auditNode.replaceChildren(el("p", "Loading audit log…", "muted"));
      return;
    }
    auditNode.replaceChildren(table(["Time", "Actor", "Action", "Entity"], state.audit, (event, column) => {
      if (column === "Time") return event.created_at;
      if (column === "Actor") return event.actor;
      if (column === "Action") return event.action;
      return `${event.entity_type}${event.entity_id ? `: ${event.entity_id}` : ""}`;
    }));
  }

  async function downloadReport(format) {
    if (!requireProject()) return;
    try {
      const blob = await apiBytes(`/api/projects/${encodeURIComponent(state.projectId)}/reports/${format}`);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `${state.project?.name || "project"}-report.${format}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      notice(`Exported ${format.toUpperCase()} report.`, "info");
    } catch (error) {
      notice(error.message, "error");
    }
  }

  $("#setup-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const error = $("#setup-error");
    const button = form.querySelector("button");
    error.textContent = "";
    button.disabled = true;
    try {
      const result = await api("/api/auth/setup", {
        method: "POST",
        body: {
          code: $("#setup-code").value,
          username: $("#setup-username").value,
          password: $("#setup-password").value,
        },
      });
      form.reset();
      showLogin();
      $("#login-username").value = result.user.username;
      const status = $("#login-status");
      status.textContent = "Administrator created. Sign in to continue.";
      status.hidden = false;
      $("#login-password").focus();
    } catch (err) {
      error.textContent = err.message;
    } finally {
      button.disabled = false;
    }
  });

  $("#login-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const error = $("#login-error");
    error.textContent = "";
    $("#login-status").hidden = true;
    try {
      const value = await api("/api/auth/login", {
        method: "POST",
        body: {
          username: $("#login-username").value,
          password: $("#login-password").value,
        },
      });
      state.me = value.user;
      $("#login-password").value = "";
      showApp();
      await loadProjects();
      history.replaceState(history.state, "", state.projectId ? "#dashboard" : "#projects");
      route();
    } catch (err) {
      error.textContent = err.message;
    }
  });

  const menuButton = $("#menu-button");
  menuButton.addEventListener("click", () => {
    menuButton.setAttribute("aria-expanded", String(menuButton.getAttribute("aria-expanded") !== "true"));
  });
  $("#sidebar-menu").addEventListener("click", (event) => {
    if (event.target.closest("[data-view-link]") && menuButton.getAttribute("aria-expanded") === "true") {
      menuButton.focus();
      menuButton.setAttribute("aria-expanded", "false");
    }
  });
  for (const tab of assetsTabs) {
    tab.addEventListener("click", () => {
      const name = tab.dataset.assetsTab;
      location.hash = name === "hosts" ? "assets" : `assets/${name}`;
    });
  }
  $("#assets-tabs").addEventListener("keydown", (event) => {
    const current = assetsTabs.indexOf(event.target);
    if (current === -1) return;
    const last = assetsTabs.length - 1;
    let next;
    switch (event.key) {
      case "ArrowLeft": next = current === 0 ? last : current - 1; break;
      case "ArrowRight": next = current === last ? 0 : current + 1; break;
      case "Home": next = 0; break;
      case "End": next = last; break;
      default: return;
    }
    event.preventDefault();
    assetsTabs[next].focus({ preventScroll: true });
    assetsTabs[next].click();
  });
  for (const tab of settingsTabs) {
    tab.addEventListener("click", () => {
      const name = tab.dataset.settingsTab;
      location.hash = name === "general" ? "settings" : `settings/${name}`;
    });
  }
  $("#settings-tabs").addEventListener("keydown", (event) => {
    const current = settingsTabs.indexOf(event.target);
    if (current === -1) return;
    const last = settingsTabs.length - 1;
    let next;
    switch (event.key) {
      case "ArrowLeft": next = current === 0 ? last : current - 1; break;
      case "ArrowRight": next = current === last ? 0 : current + 1; break;
      case "Home": next = 0; break;
      case "End": next = last; break;
      default: return;
    }
    event.preventDefault();
    settingsTabs[next].focus({ preventScroll: true });
    settingsTabs[next].click();
  });
  function openProviderKeyDialog(provider) {
    editingProvider = provider;
    $("#provider-key-title").textContent = `${provider.name} API key`;
    $("#provider-key-hint").textContent = provider.id === "censys"
      ? "Enter a Censys Platform personal access token."
      : "Enter the key issued by this provider.";
    $("#provider-key-error").textContent = "";
    $("#provider-key").value = "";
    $("#provider-key-dialog").showModal();
  }

  $("#cancel-provider-key").addEventListener("click", () => $("#provider-key-dialog").close());
  $("#provider-key-dialog").addEventListener("close", () => {
    editingProvider = null;
    $("#provider-key").value = "";
  });
  $("#provider-key-dialog").addEventListener("cancel", (event) => {
    if ($("#save-provider-key").disabled) event.preventDefault();
  });
  $("#provider-key-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = $("#save-provider-key");
    if (!editingProvider || button.disabled) return;
    const provider = editingProvider;
    const cancel = $("#cancel-provider-key");
    const field = $("#provider-key");
    const error = $("#provider-key-error");
    error.textContent = "";
    button.disabled = cancel.disabled = field.disabled = true;
    try {
      await api(`/api/settings/providers/${encodeURIComponent(provider.id)}`, {
        method: "PUT",
        body: { key: field.value.trim() },
      });
      $("#provider-key-dialog").close();
      notice(`${provider.name} key saved.`, "success");
      invalidateResources("providers", "task-types");
      await refreshCurrent();
    } catch (err) {
      error.textContent = err.message;
    } finally {
      button.disabled = cancel.disabled = field.disabled = false;
    }
  });

  $("#wordlist-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const button = $("#wordlist-upload-button");
    if (button.disabled) return;
    const error = $("#wordlist-upload-error");
    const nameField = $("#wordlist-name");
    const fileField = $("#wordlist-file");
    const name = nameField.value.trim();
    const file = fileField.files[0];
    error.textContent = "";
    button.disabled = nameField.disabled = fileField.disabled = true;
    try {
      if (!file || !file.name.toLowerCase().endsWith(".txt")) throw new Error("Choose a TXT file.");
      if (file.size > state.maxDnsWordlistBytes) throw new Error("TXT file must be at most 1 MiB.");
      let contents;
      try { contents = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer()); }
      catch { throw new Error("Choose a TXT file encoded as UTF-8."); }
      await api("/api/settings/wordlists", { method: "POST", body: { name, contents } });
      form.reset();
      notice(`Wordlist “${name}” uploaded.`, "success");
      invalidateResources("task-types");
      await refreshCurrent();
    } catch (err) {
      error.textContent = err.message;
    } finally {
      button.disabled = nameField.disabled = fileField.disabled = false;
    }
  });

  for (const event of ["input", "change"]) {
    $("#proxies-file").addEventListener(event, updateProxyControls);
  }
  $("#proxies-negative-check").addEventListener("change", updateProxyControls);
  $("#proxy-upload-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if ($("#proxies-upload-button").disabled) return;
    const file = $("#proxies-file").files[0];
    changeProxies("upload", async () => {
      if (!file.name.toLowerCase().endsWith(".txt")) throw new Error("Choose a TXT file.");
      if (file.size > 1024 * 1024) throw new Error("TXT file must be at most 1 MiB.");
      let contents;
      try { contents = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer()); }
      catch { throw new Error("Choose a TXT file encoded as UTF-8."); }
      return { filename: file.name, contents };
    }, { error: $("#proxies-upload-error") });
  });

  const proxyPasteDialog = $("#proxy-paste-dialog");
  $("#proxies-paste-button").addEventListener("click", () => {
    $("#proxies-paste-error").textContent = "";
    proxyPasteDialog.showModal();
    updateProxyControls();
  });
  $("#proxies-text").addEventListener("input", () => {
    $("#proxies-paste-error").textContent = "";
    updateProxyControls();
  });
  $("#proxies-paste-cancel").addEventListener("click", () => proxyPasteDialog.close());
  proxyPasteDialog.addEventListener("cancel", (event) => {
    if (state.proxyAction === "upload") event.preventDefault();
  });
  $("#proxy-paste-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if ($("#proxies-paste-save").disabled) return;
    const contents = $("#proxies-text").value;
    const saved = await changeProxies("upload", () => ({ contents }), { error: $("#proxies-paste-error") });
    if (saved) {
      event.target.reset();
      proxyPasteDialog.close();
    }
  });

  function proxyCheckOptions(listId) {
    const options = { list_id: listId };
    const negativeEnabled = $("#proxies-negative-check").checked;
    for (const [key, id] of Object.entries(proxyFields)) {
      if (!negativeEnabled && id.startsWith("closed-")) continue;
      const field = $(`#proxies-${id}`);
      if (field.type === "number") {
        const value = field.valueAsNumber;
        if (!Number.isInteger(value) || value < Number(field.min) || value > Number(field.max)) {
          throw new Error(`${field.labels[0].textContent} must be an integer between ${field.min} and ${field.max}.`);
        }
        options[key] = value;
      } else options[key] = field.type === "checkbox" ? field.checked : field.value.trim();
    }
    return options;
  }

  const proxyDeleteDialog = $("#proxy-delete-dialog");
  $("#proxies-lists").addEventListener("click", (event) => {
    const button = event.target.closest("[data-proxy-action]");
    if (!button || button.disabled) return;
    const { listId, proxyAction } = button.dataset;
    const list = state.proxies.lists.find((item) => item.id === listId);
    if (!list) return;
    if (proxyAction === "check") {
      changeProxies("check", () => proxyCheckOptions(listId));
    } else if (proxyAction === "cancel") {
      changeProxies("cancel", () => ({ check_id: list.check.id }));
    } else if (proxyAction === "delete") {
      state.proxyDeleteList = list;
      $("#proxies-delete-error").textContent = "";
      $("#proxy-delete-description").textContent = `Delete “${list.filename}” and its check history? The combined results will update.`;
      proxyDeleteDialog.showModal();
      updateProxyControls();
    }
  });
  $("#proxies-delete-cancel").addEventListener("click", () => proxyDeleteDialog.close());
  proxyDeleteDialog.addEventListener("cancel", (event) => {
    if (state.proxyAction === "delete") event.preventDefault();
  });
  proxyDeleteDialog.addEventListener("close", () => { state.proxyDeleteList = null; });
  $("#proxy-delete-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!state.proxyDeleteList || $("#proxies-delete-confirm").disabled) return;
    const deleted = await changeProxies("delete", undefined, {
      error: $("#proxies-delete-error"),
      listId: state.proxyDeleteList.id,
    });
    if (deleted) proxyDeleteDialog.close();
  });

  for (const format of ["txt", "json"]) {
    $(`#proxies-export-${format}`).addEventListener("click", async () => {
      const error = $("#proxies-export-error");
      error.textContent = "";
      try {
        const blob = await apiBytes(`${proxyEndpoint}/export/${format}`);
        const url = URL.createObjectURL(blob);
        const link = el("a");
        link.href = url;
        link.download = `socks-alive.${format}`;
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(url);
      } catch (err) {
        if (state.me?.role === "admin") error.textContent = err.message;
      }
    });
  }
  $(".sidebar").addEventListener("keydown", (event) => {
    if (event.key === "Escape" && menuButton.getAttribute("aria-expanded") === "true") {
      menuButton.focus();
      menuButton.setAttribute("aria-expanded", "false");
    }
  });

  $("#logout-button").addEventListener("click", async () => {
    menuButton.setAttribute("aria-expanded", "false");
    try { await api("/api/auth/logout", { method: "POST", body: {} }); } catch (_) {}
    showLogin();
  });

  const projectTabs = $$("#projects-tabs button");
  const projectActions = $("#project-actions");
  const projectDialog = $("#project-dialog");
  const confirmDialog = $("#project-confirm-dialog");
  const projectPageSize = 25;
  let projectsOffset = 0;
  let projectsSearchTimer;
  let pendingProject = null;

  function resetProjectManager() {
    clearTimeout(projectsSearchTimer);
    projectDialog.close();
    confirmDialog.close();
    dismissProjectActions();
    pendingProject = null;
    $("#projects-search").value = "";
    $("#projects-table").replaceChildren();
    $("#projects-pagination").hidden = true;
    $("#projects-active").textContent = "Active";
    $("#projects-archived").textContent = "Archived";
    selectProjectTab(projectTabs[0]);
  }

  function selectProjectTab(selected) {
    projectsOffset = 0;
    for (const tab of projectTabs) {
      tab.setAttribute("aria-selected", String(tab === selected));
      tab.tabIndex = tab === selected ? 0 : -1;
    }
    $("#projects-panel").setAttribute("aria-labelledby", selected.id);
  }

  for (const tab of projectTabs) {
    tab.addEventListener("click", () => {
      selectProjectTab(tab);
      refreshAndPoll(true);
    });
  }
  $("#projects-tabs").addEventListener("keydown", (event) => {
    let tab;
    switch (event.key) {
      case "Home": tab = projectTabs[0]; break;
      case "End": tab = projectTabs[1]; break;
      case "ArrowLeft":
      case "ArrowRight": tab = projectTabs[1 - projectTabs.indexOf(event.target)]; break;
      default: return;
    }
    event.preventDefault();
    tab.focus();
    tab.click();
  });
  $("#projects-search").addEventListener("input", () => {
    projectsOffset = 0;
    clearTimeout(projectsSearchTimer);
    projectsSearchTimer = setTimeout(() => { if (state.view === "projects") refreshAndPoll(true); }, 200);
  });
  for (const [id, step] of [["previous", -1], ["next", 1]]) {
    $("#projects-" + id).addEventListener("click", () => {
      projectsOffset = Math.max(0, projectsOffset + step * projectPageSize);
      refreshAndPoll(true);
    });
  }

  function loadProjectPage() {
    clearTimeout(projectsSearchTimer);
    const archived = $("#projects-archived").getAttribute("aria-selected") === "true";
    const q = $("#projects-search").value.trim();
    const params = new URLSearchParams({ archived, q, limit: projectPageSize, offset: projectsOffset });
    const node = $("#projects-table");
    return loadResource("project-page", "/api/projects?" + params, (page) => {
      if (projectsOffset && projectsOffset >= page.total) {
        projectsOffset = Math.max(0, Math.floor((page.total - 1) / projectPageSize) * projectPageSize);
        void refreshAndPoll(true);
        return;
      }
      $("#projects-active").textContent = `Active (${countLabel.format(page.active_count)})`;
      $("#projects-archived").textContent = `Archived (${countLabel.format(page.archived_count)})`;
      $("#projects-pagination").hidden = page.total <= projectPageSize;
      $("#projects-previous").disabled = !projectsOffset;
      $("#projects-next").disabled = projectsOffset + page.items.length >= page.total;
      $("#projects-range").textContent = `${projectsOffset + 1}–${projectsOffset + page.items.length} of ${page.total}`;
      if (!page.items.length) {
        const message = q ? "No projects match your search." : archived ? "No archived projects."
          : state.me.role === "viewer" ? "No active projects." : "Create a project to get started.";
        node.replaceChildren(el("p", message, "empty"));
        return;
      }
      const columns = ["Project", "Client", "Scope", "Active jobs", "Created"];
      if (!archived || state.me.role !== "viewer") columns.push("Actions");
      node.replaceChildren(table(columns, page.items, projectCell,
        (item) => item.project.id === state.projectId ? "current-project" : ""));
    }, {
      force: true,
      onStart() {
        dismissProjectActions();
        node.setAttribute("aria-busy", "true");
        node.inert = true;
      },
      onFinish() { node.removeAttribute("aria-busy"); node.inert = false; },
      onError(error) {
        node.replaceChildren(el("p", error.message, "error"));
        $("#projects-pagination").hidden = true;
      },
    });
  }

  function projectCell(item, column) {
    const { project, archived } = item;
    switch (column) {
      case "Project": {
        const name = archived ? el("strong", project.name) : el("button", project.name, "project-open");
        if (!archived) name.addEventListener("click", () => openProject(project.id));
        if (project.id === state.projectId) name.setAttribute("aria-current", "true");
        const description = el("span", project.description, "project-note");
        description.title = project.description;
        return append(el("div"), name, description);
      }
      case "Client": return project.client;
      case "Scope": {
        const status = item.scope_status?.replaceAll("_", " ") || "draft";
        return el("span", status[0].toUpperCase() + status.slice(1), "badge " + (status === "approved" ? "ok" : "warn"));
      }
      case "Active jobs": return countLabel.format(item.active_jobs);
      case "Created": return project.created_at;
      default: {
        const button = el("button", "⋯", "icon-button project-more");
        button.setAttribute("aria-label", "Actions for " + project.name);
        button.setAttribute("aria-controls", projectActions.id);
        button.addEventListener("click", () => showProjectActions(button, item));
        return button;
      }
    }
  }

  function showProjectActions(button, { project, archived }) {
    projectActions.replaceChildren();
    function action(text, handler, className) {
      const entry = el("button", text, className);
      entry.addEventListener("click", () => {
        dismissProjectActions();
        button.focus({ preventScroll: true });
        handler();
      });
      projectActions.appendChild(entry);
    }
    if (!archived) {
      action("Open project", () => openProject(project.id));
      if (state.me.role !== "viewer") {
        action("Edit project", () => editProject(project));
        action("Archive project", () => confirmProject(project, "archive"));
      }
    } else {
      action("Restore project", () => confirmProject(project, "restore"));
      if (state.me.role === "admin") action("Delete permanently", () => confirmProject(project, "delete"), "danger");
    }
    if (!projectActions.showPopover) {
      button.replaceWith(...projectActions.children);
      return;
    }
    projectActions.showPopover({ source: button });
    const rect = button.getBoundingClientRect();
    const { offsetWidth: width, offsetHeight: height } = projectActions;
    projectActions.style.left = Math.max(8, rect.right - width) + "px";
    projectActions.style.top = (rect.bottom + height + 12 < innerHeight ? rect.bottom + 4 : rect.top - height - 4) + "px";
    projectActions.firstChild.focus({ preventScroll: true });
  }

  function dismissProjectActions() {
    projectActions.hidePopover?.();
  }
  projectActions.addEventListener("toggle", (event) => {
    if (event.newState === "open") {
      window.addEventListener("resize", dismissProjectActions);
      window.addEventListener("scroll", dismissProjectActions, true);
    } else {
      window.removeEventListener("resize", dismissProjectActions);
      window.removeEventListener("scroll", dismissProjectActions, true);
    }
  });

  async function openProject(id) {
    if (!state.projects.some((item) => item.project.id === id)) {
      try {
        await loadProjects();
      } catch (error) {
        notice(error.message, "error");
        return;
      }
      if (!state.projects.some((item) => item.project.id === id)) {
        notice("Project no longer available. Refresh the project list.", "error");
        return;
      }
    }
    selectProject(id, true);
  }

  function editProject(project) {
    notice("");
    pendingProject = { project, action: project ? "edit" : "create" };
    $("#project-title").textContent = project ? "Edit project" : "New project";
    $("#project-save").textContent = project ? "Save changes" : "Create project";
    $("#project-error").textContent = "";
    $("#project-name").value = project?.name || "";
    $("#project-client").value = project?.client || "";
    $("#project-description").value = project?.description || "";
    projectDialog.showModal();
  }

  async function confirmProject(project, action) {
    notice("");
    const removing = action === "delete";
    const label = { archive: "Archive project", restore: "Restore project", delete: "Delete permanently" }[action];
    const pending = { project, action };
    pendingProject = pending;
    $("#project-confirm-title").textContent = label + "?";
    $("#project-confirm-description").textContent = {
      archive: `${project.name} will be removed from the project selector. All data will be preserved. You can restore it from Archived.`,
      restore: `${project.name} will be available in the project selector again.`,
      delete: `This will permanently delete ${project.name}, its history and all associated results and files. This cannot be undone.`,
    }[action];
    $("#project-confirm-error").textContent = "";
    $("#project-confirm").className = removing ? "danger" : "primary";
    $("#project-confirm").textContent = removing ? "Delete project" : label;
    $("#project-confirm").disabled = removing;
    $("#project-confirm-field").hidden = true;
    $("#project-confirm-name").value = "";
    $("#project-summary").hidden = true;
    confirmDialog.showModal();
    if (!removing) return;
    try {
      const summary = await api(`/api/projects/${encodeURIComponent(project.id)}/deletion-summary`);
      if (pending !== pendingProject || !confirmDialog.open) return;
      if (summary.name !== project.name) throw new Error("Project name changed. Refresh the project list.");
      const list = $("#project-summary");
      list.replaceChildren();
      for (const [field, title] of [["rules", "Scope rules"], ["assets", "Assets"], ["jobs", "Scan jobs"], ["findings", "Findings"]]) {
        append(list, el("dt", title), el("dd", countLabel.format(summary[field])));
      }
      list.hidden = false;
      $("#project-confirm-field label").textContent = `Type ${project.name} to confirm deletion`;
      $("#project-confirm-field").hidden = false;
      $("#project-confirm-name").focus();
    } catch (error) {
      if (pending === pendingProject) $("#project-confirm-error").textContent = error.message;
    }
  }

  $("#project-confirm-name").addEventListener("input", (event) => {
    $("#project-confirm").disabled = event.target.value !== pendingProject?.project?.name;
  });
  for (const button of $$("[data-project-cancel]")) {
    button.addEventListener("click", () => button.closest("dialog").close());
  }
  for (const button of $$("#new-project-button, #projects-create")) {
    button.addEventListener("click", () => editProject(null));
  }
  for (const dialog of [projectDialog, confirmDialog]) {
    dialog.addEventListener("cancel", (event) => {
      if (dialog.hasAttribute("aria-busy")) event.preventDefault();
    });
    dialog.querySelector("form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const user = state.me;
      const { project, action } = pendingProject;
      const submit = dialog.querySelector('[type="submit"]');
      if (submit.disabled) return;
      const errorNode = dialog.querySelector(".error");
      const path = project ? "/api/projects/" + encodeURIComponent(project.id) : "/api/projects";
      const options = { method: "POST" };
      let suffix = "";
      if (dialog === projectDialog) {
        if (project) options.method = "PUT";
        options.body = { name: $("#project-name").value, client: $("#project-client").value, description: $("#project-description").value };
      } else if (action === "delete") {
        options.method = "DELETE";
        options.body = { confirmation: $("#project-confirm-name").value };
      } else suffix = "/" + action;
      dialog.setAttribute("aria-busy", "true");
      for (const control of dialog.querySelectorAll("button, input, textarea")) control.disabled = true;
      errorNode.textContent = "";
      let result;
      try {
        result = await api(path + suffix, options);
      } catch (error) {
        errorNode.textContent = error.message;
        return;
      } finally {
        dialog.removeAttribute("aria-busy");
        for (const control of dialog.querySelectorAll("button, input, textarea")) control.disabled = false;
      }
      if (state.me !== user) return;
      dialog.close();
      try {
        await loadProjects();
        if (state.me !== user) return;
        if (action === "create") await openProject(result.project.id);
        else if (state.view === "projects") await refreshAndPoll(true);
      } catch (error) {
        notice("Change saved. Could not refresh projects. " + error.message, "error");
        return;
      }
      const message = { create: "Project created. Add and approve scope before submitting scans.", edit: "Project updated.",
        archive: "Project archived.", restore: "Project restored.", delete: "Project deleted." }[action];
      notice(result.warning || message, result.warning ? "error" : "success");
    });
  }

  $("#project-select").addEventListener("change", (event) => {
    const id = event.target.value;
    selectProject(id, Boolean(id) && state.view === "projects");
  });

  $("#refresh-button").addEventListener("click", async () => {
    if (state.view === "projects") {
      try { await loadProjects(); }
      catch (error) { notice(error.message, "error"); return; }
    }
    refreshAndPoll(true);
  });

  function updateScopeControls() {
    const editable = Boolean(state.scope) && state.me?.role !== "viewer" && !state.scopeSaving;
    for (const id of ["rule-kind", "rule-value", "rule-exclusion", "add-rule-button", "scope-note", "save-approve-scope-button"]) {
      $(`#${id}`).disabled = !editable;
    }
    $("#cancel-scope-button").disabled = !editable || !scopeHasChanges();
    $("#project-select").disabled = state.scopeSaving;
  }

  function updateRecordHint() {
    const hints = {
      exact_domain: ["example.com", "DNS name, for example example.com."],
      ip: ["203.0.113.10", "IPv4 or IPv6 address, for example 203.0.113.10 or 2001:db8::1."],
      cidr: ["203.0.113.0/24", "Network with prefix length, for example 203.0.113.0/24 or 2001:db8::/32."],
    };
    const [placeholder, hint] = hints[$("#rule-kind").value];
    $("#rule-value").placeholder = placeholder;
    $("#rule-value-hint").textContent = hint;
    $("#rule-value").setCustomValidity("");
  }

  function normalizedRecordValue(kind, value) {
    if (kind !== "exact_domain") return value;
    let hostname;
    if (/[/\\:@?#%\s]/u.test(value) || value.startsWith("*.")) {
      throw new Error("Enter a DNS name such as example.com, without a URL or wildcard.");
    }
    try { hostname = new URL(`https://${value}`).hostname.replace(/\.$/, ""); }
    catch { throw new Error("Enter a valid DNS name such as example.com."); }
    const labels = hostname.split(".");
    if (hostname.length > 253 || !labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))
      || (hostname !== "localhost" && (labels.length < 2 || /^\d+$/.test(labels.at(-1))))) {
      throw new Error("Enter a complete DNS name such as example.com.");
    }
    return hostname;
  }

  $("#rule-kind").addEventListener("change", updateRecordHint);
  $("#rule-value").addEventListener("input", () => $("#rule-value").setCustomValidity(""));
  $("#scope-search").addEventListener("input", renderScope);
  $("#scope-note").addEventListener("input", updateScopeControls);
  $("#add-rule-button").addEventListener("click", () => {
    if (!state.scope || state.scopeSaving || state.me?.role === "viewer") return;
    const input = $("#rule-value");
    try {
      const value = input.value.trim();
      if (!value) throw new Error("Enter a record value.");
      const rule = {
        kind: $("#rule-kind").value,
        value: normalizedRecordValue($("#rule-kind").value, value),
        exclusion: $("#rule-exclusion").checked,
        verified: true,
      };
      if (state.rules.some((item) => sameRule(item, rule))) throw new Error("This record is already in the list.");
      state.rules.push(rule);
      input.value = "";
      $("#rule-exclusion").checked = false;
      $("#scope-search").value = "";
      $("#scope-error").textContent = "";
      renderScope();
      const scroller = $("#scope-rules .table-wrap");
      if (scroller) scroller.scrollTop = scroller.scrollHeight;
    } catch (error) {
      $("#scope-error").textContent = error.message;
      input.setCustomValidity(error.message);
      input.reportValidity();
    }
  });

  const cancelDialog = $("#cancel-scope-dialog");
  $("#cancel-scope-button").addEventListener("click", () => {
    const { added, removed } = scopeChanges();
    const note = $("#scope-note").value.trim() ? " The revision note will also be discarded." : "";
    $("#cancel-scope-description").textContent =
      `Discard ${added + removed} record changes? This will undo the additions (${added}) and removals (${removed}).${note}`;
    cancelDialog.showModal();
  });
  cancelDialog.addEventListener("close", () => {
    if (!state.scope || cancelDialog.returnValue !== "discard") return;
    applyScope(state.scope);
    $("#scope-note").value = "";
    $("#rule-value").value = "";
    $("#rule-exclusion").checked = false;
    $("#scope-search").value = "";
    $("#scope-error").textContent = "";
    $("#rule-value").setCustomValidity("");
    renderScope();
  });

  async function saveScope() {
    if (!state.scope || state.scopeSaving || !requireProject()) return;
    const projectId = state.projectId;
    const user = state.me;
    const rules = state.rules.map(({ kind, value, exclusion, verified }) => ({ kind, value, exclusion, verified }));
    state.scopeSaving = true;
    markForRender(renderScope);
    $("#scope-error").textContent = "";
    try {
      const value = await api(`/api/projects/${encodeURIComponent(projectId)}/scope`, {
        method: "PUT",
        body: { rules, expected_version: state.scope.version, note: $("#scope-note").value, approve: true },
      });
      if (state.projectId !== projectId || state.me !== user) return;
      applyScope(value.scope);
      markForRender(renderScope);
      if (state.view === "scans") updateScanLaunch();
      invalidateResources("scope");
      invalidateCandidates();
      $("#scope-note").value = "";
      notice("The records have been successfully added.", "success");
      await loadProjects();
      if (state.projectId !== projectId || state.me !== user) return;
      state.scopeSaving = false;
      await loadScope();
    } catch (error) {
      if (state.projectId === projectId && state.me === user) $("#scope-error").textContent = error.message;
    } finally {
      if (state.projectId === projectId && state.me === user) {
        state.scopeSaving = false;
        markForRender(renderScope);
        updateScopeControls();
        if (state.view === "scans") updateScanLaunch();
      }
    }
  }

  $("#save-approve-scope-button").addEventListener("click", saveScope);
  updateRecordHint();

  const scanModules = [
    { id: "subdomains", title: "Subdomain Enumeration", family: "recon", mode: "Passive Recon", tone: "green",
      tasks: ["subdomains.subfinder", "subdomains.discover", "dns.records", "dns.wordlist"],
      description: "Find subdomains with Subfinder, Certificate Transparency or a DNS wordlist, and query DNS records for names in Scope. Only names with confirmed A/AAAA records are added to Assets. Names without addresses stay in job artifacts. Scope exclusions apply.",
      planned: "Subdomain-only ffuf. Subfinder and dnsx wordlist discovery are available." },
    { id: "assets", title: "Asset Discovery", family: "recon", mode: "Passive Recon", tone: "yellow",
      tasks: ["reverse.ip"],
      description: "Enrich project Assets using their DNS names and IP addresses, passive reverse-IP sources, DNS verification and local classification.",
      planned: "hakrevdns, theHarvester and WhatWeb. ASN and cloud-storage discovery are planned." },
    { id: "crawling", title: "Web Crawling", family: "recon", mode: "Active Recon", tone: "orange",
      tasks: ["urls.passive", "http.crawl", "paths.discover"],
      description: "Collect historical URLs from public archives and discover pages on approved hosts. Normalize URLs excludes static files, removes tracking parameters and fragments, and merges duplicates.",
      planned: "Katana and JavaScript rendering." },
    { id: "http", title: "HTTP Probing", family: "recon", mode: "Active Recon", tone: "blue",
      tasks: ["http.probe"],
      description: "Check approved domains or URLs for HTTP reachability, status codes, response headers and technology hints. Requests and redirects follow the current scope and network policy.",
      planned: "httpx integration." },
    { id: "ports", title: "Port Scanning", family: "recon", mode: "Active Recon", tone: "purple",
      tasks: ["tcp.connect", "nmap.profile"],
      description: "Scan IP addresses from selected project Assets with native TCP connect or the optional unprivileged Nmap service profile. Choose a port preset or enter ports separated by commas in settings.",
      planned: "Nmap presets for web ports, the 1,000 most common ports, and OS/service information after discovering open ports." },
    { id: "network-vulnerabilities", title: "Network Vulnerability", family: "vulnerability", mode: "Active checks", tone: "pink", tasks: [],
      description: "Network vulnerability integrations are planned. This card will become selectable when an executable task is available.",
      planned: "sqlmap, Nmap vulnerability scripts and Nuclei. The sqlmap placement is retained from the product plan; its target remains a web application." },
    { id: "web-vulnerabilities", title: "WEB Vulnerability", family: "vulnerability", mode: "Active checks", tone: "neutral",
      tasks: ["web.checks"],
      description: "Run the implemented versioned HTTP/TLS checks for HSTS, certificate expiry and Secure cookies. The current checks are native Rust implementations.",
      planned: "Nmap web-vulnerability scripts, Nikto and Nuclei." },
  ];
  const selectedModules = new Set();
  const scanChoices = new Map();
  const scanParams = new Map();
  const submissionKeys = new Map();
  let scanning = false;
  let preparingScans = false;
  const targetSelections = new Map();
  let settingsTargetIds = new Set();
  let targetPickerDraft = new Set();
  let targetPickerRows = [];
  let targetPickerSearch = [];
  let targetPickerMatches = [];
  let targetPickerQuery = "";
  let targetPickerTimer;
  let targetPickerOffset = 0;
  let settingsModule = null;
  let settingsUseProxies = false;
  let settingsProxySource = "combined";
  let settingsSecondPass = true;

  function moduleTasks(module) {
    return module.tasks.map((name) => state.taskTypes.find((task) => task.name === name)).filter(Boolean);
  }

  function svgIcon(name) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS(svg.namespaceURI, "use");
    use.setAttribute("href", `#icon-${name}`);
    svg.appendChild(use);
    return svg;
  }

  function renderScanModules() {
    for (const module of scanModules) {
      const available = moduleTasks(module).filter((task) => task.available);
      if (available.length && !scanChoices.has(module.id)) {
        const preferred = module.id === "crawling" ? "http.crawl" : module.id === "ports" ? "tcp.connect" : available[0].name;
        scanChoices.set(module.id, new Set([available.find((task) => task.name === preferred)?.name || available[0].name]));
      }
    }
    for (const family of ["recon", "vulnerability"]) {
      const container = $(`#${family}-modules`);
      clear(container);
      for (const module of scanModules.filter((item) => item.family === family)) {
        const available = moduleTasks(module).some((task) => task.available);
        const card = el("article", null, `scan-module scan-tone-${module.tone}`);
        card.classList.toggle("is-selected", selectedModules.has(module.id));
        const tools = el("div", null, "scan-module-tools");
        for (const [icon, action, label] of [["info", "info", "Information"], ["settings", "settings", "Settings"]]) {
          const button = el("button", null, "scan-card-action");
          button.type = "button";
          button.setAttribute("aria-label", `${label} for ${module.title}`);
          button.appendChild(svgIcon(icon));
          button.addEventListener("click", () => openScanDialog(module, action));
          tools.appendChild(button);
        }
        const label = el("label", null, "scan-module-choice");
        const checkbox = el("input");
        checkbox.type = "checkbox";
        checkbox.checked = selectedModules.has(module.id);
        checkbox.disabled = !available || scanning || state.me?.role === "viewer";
        checkbox.setAttribute("aria-label", `Select ${module.title}`);
        const title = el("span", module.title.replace(" ", "\n"), "scan-module-title");
        const mode = el("span", available ? (module.id === "assets" ? (state.discoveryHttpEnrichment ? "DNS + Active HTTP" : "Passive sources + DNS") : module.mode) : "Not available yet", "scan-module-mode");
        append(label, checkbox, title, mode);
        checkbox.addEventListener("change", () => {
          if (checkbox.checked) selectedModules.add(module.id);
          else selectedModules.delete(module.id);
          card.classList.toggle("is-selected", checkbox.checked);
          updateScanLaunch();
        });
        append(card, tools, label);
        container.appendChild(card);
      }
    }
    updateScanLaunch();
  }

  function updateScanLaunch() {
    const ready = state.scope?.status === "approved";
    const titles = scanModules.filter((module) => selectedModules.has(module.id)).map((module) => module.title);
    $("#start-scanning-button").disabled = scanning || preparingScans || !state.projectId || !selectedModules.size || state.me?.role === "viewer";
    $("#start-scanning-button").textContent = scanning ? "Submitting…" : "Start scanning";
    $("#scan-selection-status").textContent = !state.projectId ? "Select a project to start scanning."
      : !state.scope ? "Loading project scope…"
      : !ready ? "Approve the project scope before starting."
      : titles.length ? `Selected: ${titles.join(", ")}` : "Select one or more techniques.";
  }

  const scanFieldLabels = {
    domains: "Domains", targets: "Targets", domain: "Domain", ips: "IP addresses",
    sources: "Sources", resolve: "Resolve IP addresses", providers: "Providers",
    record_types: "DNS record types", wordlist: "Wordlist", concurrency: "Parallel lookups", rate_limit: "DNS requests per second", resolver: "DNS resolver", words: "Wordlist", mode: "Scan mode", seeds: "Starting URLs",
    base_urls: "Base URLs", ports: "TCP ports", max_pages: "Maximum pages",
    max_depth: "Maximum depth", proxy_profile: "SOCKS5 profile", cookie_names: "Session cookie names", limit: "Maximum URLs",
    proxy_attempts: "Proxy attempts", proxy_confirmations: "Confirmations required",
  };

  const scanTargetFields = new Set(["domains", "domain", "targets", "ips", "seeds", "base_urls"]);

  // Shared by every module settings dialog; field order is reading/tab order too.
  function scanSettingProperties(task) {
    const properties = Object.entries(task.params_schema.properties || {});
    if (task.name !== "dns.wordlist") return properties;
    const order = ["concurrency", "rate_limit", "resolver", "wordlist"];
    return properties.sort(([a], [b]) => (order.indexOf(a) < 0 ? order.length : order.indexOf(a))
      - (order.indexOf(b) < 0 ? order.length : order.indexOf(b)));
  }

  function scanMultiSelect(task, key, property, selected, id, disabled) {
    const menu = el("details", null, "scan-multiselect");
    const trigger = el("summary"); trigger.id = id;
    const value = el("span"); value.id = `${id}-value`;
    trigger.setAttribute("aria-labelledby", `${id}-label ${value.id}`);
    const options = el("div", null, "scan-multiselect-options");
    options.setAttribute("role", "group"); options.setAttribute("aria-labelledby", `${id}-label`);
    const update = () => {
      const checked = [...options.querySelectorAll("input:checked")].map((input) => input.dataset.scanValue);
      value.textContent = checked.length ? checked.join(", ") : "Select options";
    };
    for (const option of property.items.enum) {
      const input = el("input"); input.type = "checkbox";
      input.dataset.task = task.name; input.dataset.scanParam = key; input.dataset.scanValue = option;
      input.checked = selected?.includes(option) || false; input.disabled = disabled;
      input.addEventListener("change", update);
      const label = el("label", null, "checkbox"); append(label, input, el("span", option));
      options.appendChild(label);
    }
    trigger.setAttribute("aria-disabled", String(disabled));
    if (disabled) { trigger.tabIndex = -1; trigger.addEventListener("click", (event) => event.preventDefault()); }
    menu.addEventListener("toggle", () => {
      if (!menu.open) return;
      const bounds = menu.closest("dialog").getBoundingClientRect();
      const rect = trigger.getBoundingClientRect();
      const below = Math.min(innerHeight, bounds.bottom) - rect.bottom;
      const above = rect.top - Math.max(0, bounds.top);
      menu.classList.toggle("opens-up", below < options.offsetHeight + 4 && above > below);
    });
    append(trigger, value, svgIcon("chevron-down"));
    append(menu, trigger, options); update();
    return menu;
  }

  document.addEventListener("pointerdown", (event) => {
    for (const menu of $$(".scan-multiselect[open]")) if (!menu.contains(event.target)) menu.open = false;
  });
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    const menus = $$(".scan-multiselect[open]");
    if (!menus.length) return;
    event.preventDefault(); event.stopPropagation();
    for (const menu of menus) { menu.open = false; menu.querySelector("summary").focus(); }
  }, true);

  function scanExecutionLimits(task) {
    const details = el("details", null, "scan-execution-limits");
    details.appendChild(el("summary", "Execution limits"));
    const list = el("dl");
    for (const [key, value] of Object.entries(task.limits || {})) {
      const item = el("div");
      const label = key.replaceAll("_", " ").replace(/ seconds$/, " (seconds)").replace(/ bytes$/, " (bytes)");
      append(item, el("dt", label[0].toUpperCase() + label.slice(1)), el("dd", typeof value === "number" ? countLabel.format(value) : String(value)));
      list.appendChild(item);
    }
    details.appendChild(list);
    return details;
  }

  function scopeScanDomains() {
    const rules = state.scope?.rules || [];
    return [...new Set(rules.filter((rule) => !rule.exclusion && ["exact_domain", "subdomain_tree"].includes(rule.kind)
      && !rules.some((excluded) => excluded.exclusion && (excluded.kind === "exact_domain" ? excluded.value === rule.value
        : excluded.kind === "subdomain_tree" && (rule.value === excluded.value || rule.value.endsWith(`.${excluded.value}`)))))
      .map((rule) => rule.value))];
  }

  function hiddenScanField(task, key) {
    return scanTargetFields.has(key) || (task.name === "http.probe" && key === "mode") || (task.name === "subdomains.subfinder" && ["sources", "resolve"].includes(key))
      || (task.name === "subdomains.discover" && key === "providers")
      || (task.name === "reverse.ip" && ["providers", "use_configured_censys"].includes(key))
      || (task.name === "dns.wordlist" && key === "words")
      || ((task.name === "tcp.connect" || task.name === "nmap.profile") && ["use_combined_proxies", "proxy_list_id"].includes(key))
      || (task.name === "tcp.connect" && ["proxy_profile", "second_pass"].includes(key));
  }

  function defaultScanParams(task) {
    const params = { ...(scanParams.get(task.name) || {}) };
    const domains = scopeScanDomains();
    if (task.name === "dns.wordlist") {
      for (const [key, property] of Object.entries(task.params_schema.properties || {})) {
        if (params[key] === undefined && property.default !== undefined) params[key] = property.default;
      }
    }
    if (task.name === "reverse.ip" && !params.sources) params.sources = ["ptr", "shodan_internetdb"];
    if (scanModules.find((module) => module.id === "subdomains").tasks.includes(task.name)) {
      for (const key of Object.keys(task.params_schema.properties || {})) {
        if (key === "domain") params.domain = domains[0] || "";
        else if (["domains", "targets"].includes(key)) params[key] = domains;
      }
    }
    return params;
  }

  function savedTargetIds(module) {
    if (!targetSelections.has(module.id)) {
      let ids = [];
      try { ids = JSON.parse(localStorage.getItem(`lastest.targets.${state.projectId}.${module.id}`) || "[]"); } catch (_) {}
      targetSelections.set(module.id, new Set(Array.isArray(ids) ? ids.filter((id) => typeof id === "string") : []));
    }
    return targetSelections.get(module.id);
  }

  function proxyScanKey(module) {
    return `lastest.proxies.${state.projectId}.${module.id}`;
  }

  function proxySourceKey(module) {
    return `lastest.proxies.source.${state.projectId}.${module.id}`;
  }

  function proxySecondPassKey(module) {
    return `lastest.proxies.second-pass.${state.projectId}.${module.id}`;
  }

  function savedProxyScan(module) {
    try { return localStorage.getItem(proxyScanKey(module)) === "1"; } catch (_) { return false; }
  }

  function rememberProxyScan(module, enabled) {
    try { localStorage.setItem(proxyScanKey(module), enabled ? "1" : "0"); } catch (_) {}
  }

  function savedProxySource(module) {
    try {
      const source = localStorage.getItem(proxySourceKey(module));
      if (source) return source;
      if (localStorage.getItem(proxyScanKey(module)) === "1") return "combined";
    } catch (_) {}
    return "combined";
  }

  function rememberProxySource(module, source) {
    try { localStorage.setItem(proxySourceKey(module), source || "combined"); } catch (_) {}
  }

  function savedSecondPass(module) {
    try {
      const value = localStorage.getItem(proxySecondPassKey(module));
      return value === null ? true : value === "1";
    } catch (_) { return true; }
  }

  function rememberSecondPass(module, enabled) {
    try { localStorage.setItem(proxySecondPassKey(module), enabled ? "1" : "0"); } catch (_) {}
  }

  function loadProxyAvailability(force = false) {
    return loadResource("proxy-availability", "/api/proxies/availability", (value) => {
      state.proxyAvailability = value;
    }, { force });
  }

  async function targetCatalog() {
    const user = state.me;
    const projectId = state.projectId;
    const data = await loadResource("target-catalog", `/api/projects/${encodeURIComponent(projectId)}/assets/targets`, null, { force: true });
    if (!data || state.projectId !== projectId || state.me !== user) throw new Error("Project changed. Select targets in the current project.");
    return data;
  }

  function readinessMessage(data) {
    if (data.next === "scope_empty") return "Add DNS names, IP addresses or Networks to project Scope first.";
    if (data.next === "approve_scope") return "Approve the project Scope before starting scans.";
    if (data.next === "enumerate_subdomains") return "Assets are empty and Scope contains DNS names. Run Subdomain Enumeration first to populate Assets.";
    return data.import_error || `Assets are empty. Import ${data.import_count} IP addresses from project Scope? This adds inventory records without scanning the network.`;
  }

  async function ensureAssetReadiness(data) {
    if (data.next === "ready") return true;
    $("#asset-readiness-description").textContent = readinessMessage(data);
    $("#asset-readiness-error").textContent = "";
    const action = $("#asset-readiness-action");
    const importing = data.next === "import_scope";
    action.textContent = importing ? "Import from Scope" : data.next === "enumerate_subdomains" ? "Configure Subdomain Enumeration" : "Open Scope";
    action.disabled = importing && !!data.import_error;
    action.onclick = async () => {
      const projectId = state.projectId;
      if (importing) {
        action.disabled = true;
        try {
          await api(`/api/projects/${encodeURIComponent(projectId)}/assets/import-scope`, { method: "POST", body: { scope_version: data.scope_version } });
          if (state.projectId !== projectId) return;
          $("#asset-readiness-dialog").close();
          invalidateResources("assets", "dashboard");
          notice("IP addresses imported into Assets. Select hosts in module settings, then start scanning.", "success");
          await refreshAndPoll();
        } catch (error) { if (projectId === state.projectId) $("#asset-readiness-error").textContent = error.message; }
        finally { action.disabled = false; }
      } else {
        $("#asset-readiness-dialog").close();
        if (data.next === "enumerate_subdomains") {
          selectedModules.clear(); selectedModules.add("subdomains"); renderScanModules();
          openScanDialog(scanModules.find((module) => module.id === "subdomains"), "settings");
        } else location.hash = "#scope";
      }
    };
    $("#asset-readiness-dialog").showModal();
    return false;
  }

  function updateTargetSummary() {
    const summary = $("#scan-target-summary");
    if (summary) summary.textContent = `${settingsTargetIds.size} ${settingsTargetIds.size === 1 ? "host" : "hosts"} selected`;
  }

  function targetEligible(row, module) {
    return module.id === "http" ? row.urls.length > 0 : module.id === "ports" ? row.ips.length > 0 : true;
  }

  async function openTargetPicker(module) {
    $("#scan-settings-error").textContent = "";
    try {
      const data = await targetCatalog();
      if (settingsModule?.id !== module.id || !$("#scan-module-dialog").open) return;
      if (data.next !== "ready") {
        $("#scan-settings-error").textContent = readinessMessage(data);
        return;
      }
      targetPickerRows = data.items;
      const eligibleIds = new Set(targetPickerRows.filter((row) => targetEligible(row, module)).map((row) => row.id));
      targetPickerDraft = new Set([...settingsTargetIds].filter((id) => eligibleIds.has(id)));
      targetPickerSearch = targetPickerRows.map((row) => [row.host || "", ...row.ips].join("\n").toLowerCase());
      targetPickerMatches = targetPickerRows;
      targetPickerQuery = "";
      targetPickerOffset = 0;
      $("#asset-target-search").value = "";
      $("#asset-target-title").textContent = `Select hosts · ${module.title}`;
      $("#asset-target-hint").textContent = module.id === "http" ? "Select hosts with stored URLs. Hosts without URLs need Web Crawling first." : module.id === "ports" ? "The scan checks IP addresses associated with selected Assets." : "Select Assets for this module.";
      renderTargetPicker();
      $("#asset-target-dialog").showModal();
    } catch (error) { $("#scan-settings-error").textContent = error.message; }
  }

  function filteredTargetRows() {
    const query = $("#asset-target-search").value.trim().toLowerCase();
    if (query !== targetPickerQuery) {
      targetPickerQuery = query;
      targetPickerMatches = query ? targetPickerRows.filter((_, index) =>
        targetPickerSearch[index].includes(query)) : targetPickerRows;
    }
    return targetPickerMatches;
  }

  function clearTargetPicker() {
    clearTimeout(targetPickerTimer);
    targetPickerDraft.clear();
    targetPickerRows = [];
    targetPickerSearch = [];
    targetPickerMatches = [];
    targetPickerQuery = "";
    $("#asset-target-rows").replaceChildren();
  }

  function renderTargetPicker() {
    clearTimeout(targetPickerTimer);
    const rows = filteredTargetRows();
    targetPickerOffset = Math.min(targetPickerOffset, Math.floor(Math.max(0, rows.length - 1) / 50) * 50);
    $("#asset-target-rows").replaceChildren(table(["Select", "DNS name / IP", "Confidence / interest", "URLs"], rows.slice(targetPickerOffset, targetPickerOffset + 50), (row, column) => {
      if (column === "DNS name / IP") {
        const cell = el("div", row.host || row.ips.join(", "));
        if (row.host && row.ips.length) cell.appendChild(el("div", row.ips.join(", "), "muted"));
        return cell;
      }
      if (column === "Confidence / interest") return `${row.confidence || "unknown"} / ${row.interest || "unknown"}`;
      if (column === "URLs") return row.urls.length;
      const input = el("input"); input.type = "checkbox"; input.checked = targetPickerDraft.has(row.id);
      input.disabled = !targetEligible(row, settingsModule);
      input.setAttribute("aria-label", `Select ${row.host || row.ips.join(", ")}`);
      input.addEventListener("change", () => {
        if (input.checked) targetPickerDraft.add(row.id); else targetPickerDraft.delete(row.id);
        $("#asset-target-count").textContent = `${targetPickerDraft.size} selected · ${rows.length} matching hosts`;
      });
      return input;
    }));
    $("#asset-target-count").textContent = `${targetPickerDraft.size} selected · ${rows.length} matching hosts`;
    $("#asset-target-page").textContent = rows.length ? `${targetPickerOffset + 1}–${Math.min(targetPickerOffset + 50, rows.length)} of ${rows.length}` : "0 hosts";
    $("#asset-target-previous").disabled = targetPickerOffset === 0;
    $("#asset-target-next").disabled = targetPickerOffset + 50 >= rows.length;
  }

  $("#asset-target-search").addEventListener("input", () => {
    targetPickerOffset = 0;
    clearTimeout(targetPickerTimer);
    targetPickerTimer = setTimeout(renderTargetPicker, 120);
  });
  $("#asset-target-dialog").addEventListener("close", () => {
    if (!$("#asset-target-dialog").open) clearTargetPicker();
  });
  $("#asset-target-all").addEventListener("click", () => { for (const row of filteredTargetRows()) if (targetEligible(row, settingsModule)) targetPickerDraft.add(row.id); renderTargetPicker(); });
  $("#asset-target-none").addEventListener("click", () => { targetPickerDraft.clear(); renderTargetPicker(); });
  $("#asset-target-save").addEventListener("click", () => { settingsTargetIds = new Set(targetPickerDraft); updateTargetSummary(); $("#asset-target-dialog").close(); });
  $("#asset-target-cancel").addEventListener("click", () => $("#asset-target-dialog").close());
  $("#asset-target-previous").addEventListener("click", () => { targetPickerOffset -= 50; renderTargetPicker(); });
  $("#asset-target-next").addEventListener("click", () => { targetPickerOffset += 50; renderTargetPicker(); });
  $("#asset-readiness-cancel").addEventListener("click", () => $("#asset-readiness-dialog").close());

  function proxySourceOptionLabel(availability, source) {
    if (source === "combined") {
      return `Combined results (${countLabel.format(availability?.working_count || 0)} working)`;
    }
    const list = (availability?.lists || []).find((item) => item.id === source);
    const warning = list?.negative_check_enabled === false ? " · no negative check" : "";
    return list ? `${list.filename} (${countLabel.format(list.working_count || 0)} working)${warning}` : "Saved list (not available)";
  }

  function fillProxySourceOptions(select) {
    if (!select) return;
    const availability = state.proxyAvailability;
    const sources = [{ value: "combined", label: proxySourceOptionLabel(availability, "combined") }];
    for (const list of availability?.lists || []) {
      sources.push({ value: list.id, label: proxySourceOptionLabel(availability, list.id) });
    }
    const signature = JSON.stringify(sources);
    if (select.dataset.signature !== signature) {
      select.replaceChildren(...sources.map((source) => new Option(source.label, source.value)));
      select.dataset.signature = signature;
    }
    if (!sources.some((source) => source.value === settingsProxySource)) settingsProxySource = "combined";
    select.value = settingsProxySource;
  }

  function selectedProxyWorkingCount(availability, source) {
    if (!availability) return 0;
    if (source === "combined") {
      return Math.max(0, (availability.working_count || 0) - (availability.unverified_count || 0));
    }
    const list = (availability.lists || []).find((item) => item.id === source);
    if (!list || list.negative_check_enabled === false) return 0;
    return list.working_count || 0;
  }

  function proxyScanHintText(module, checked) {
    const availability = state.proxyAvailability;
    if (!availability) return "Loading the SOCKS proxy sources…";
    if (settingsProxySource !== "combined") {
      const list = (availability.lists || []).find((item) => item.id === settingsProxySource);
      if (list?.negative_check_enabled === false) {
        return "This list was checked without the negative proxy sanity check; its proxies will be ignored. Re-run the check with Negative check enabled.";
      }
    }
    const count = selectedProxyWorkingCount(availability, settingsProxySource);
    if (!count) {
      if (settingsProxySource === "combined" && availability.unverified_count > 0) {
        return "All working proxies in Combined results were checked without the negative proxy sanity check. Re-run those checks with Negative check enabled.";
      }
      return settingsProxySource === "combined"
        ? "Combined results has no working proxies. Ask an administrator to run a check in Administration → SOCKS."
        : "This saved list has no working proxies. Choose another source or ask an administrator to run a check.";
    }
    let text = settingsProxySource === "combined"
      ? `Combined results: ${countLabel.format(count)} working ${count === 1 ? "proxy" : "proxies"}.`
      : `${proxySourceOptionLabel(availability, settingsProxySource)}.`;
    const checkedAt = settingsProxySource === "combined"
      ? availability.checked_at
      : (availability.lists || []).find((item) => item.id === settingsProxySource)?.last_checked_at;
    if (checkedAt) text += ` Last checked ${displayTime(checkedAt)}.`;
    if (settingsProxySource === "combined" && availability.unverified_count > 0) {
      text += ` ${countLabel.format(availability.unverified_count)} ${availability.unverified_count === 1 ? "proxy" : "proxies"} from lists checked without Negative check will be ignored.`;
    }
    if (settingsProxySource !== "combined"
      && (availability.lists || []).find((item) => item.id === settingsProxySource)?.negative_check_enabled === false) {
      text += " This list was checked without Negative check; its proxies will be ignored. Re-run the check with Negative check enabled.";
    }
    text += " Proxy attempts and Confirmations required are configured in the task settings below. Uncheck to connect directly from the worker IP.";
    if (checked && scanChoices.get(module.id)?.has("nmap.profile") && !availability.proxychains_configured) {
      text += " Nmap through SOCKS requires proxychains_path on the worker; configure it or use tcp.connect only.";
    }
    return text;
  }

  function updateProxyParamFields() {
    for (const key of ["proxy_attempts", "proxy_confirmations"]) {
      for (const field of $$(`#scan-dialog-content .scan-setting-${key}`)) {
        field.hidden = !settingsUseProxies;
      }
    }
  }

  function refreshProxyScanControl(module) {
    const toggle = $("#scan-use-proxies");
    if (!toggle) return;
    const select = $("#scan-proxy-source");
    const hint = $("#scan-use-proxies-hint");
    fillProxySourceOptions(select);
    const availability = state.proxyAvailability;
    toggle.disabled = scanning || state.me?.role === "viewer" || !availability?.working_count;
    if (select) {
      select.hidden = !settingsUseProxies;
      select.disabled = scanning || state.me?.role === "viewer" || !settingsUseProxies;
    }
    const secondWrap = $("#scan-second-pass-wrap");
    if (secondWrap) {
      secondWrap.hidden = !settingsUseProxies;
      const second = secondWrap.querySelector("input");
      if (second) second.disabled = scanning || state.me?.role === "viewer" || !settingsUseProxies;
    }
    if (hint) hint.textContent = proxyScanHintText(module, toggle.checked);
    updateProxyParamFields();
  }

  function proxyScanControl(module) {
    const wrap = el("div", null, "scan-connection-settings");
    const label = el("label", null, "checkbox");
    const toggle = el("input");
    toggle.type = "checkbox";
    toggle.id = "scan-use-proxies";
    toggle.checked = settingsUseProxies;
    toggle.addEventListener("change", () => {
      settingsUseProxies = toggle.checked;
      refreshProxyScanControl(module);
    });
    append(label, toggle, el("span", "Scan through SOCKS proxies"));
    const sourceField = el("div", null, "field scan-proxy-source");
    const sourceLabel = el("label", "Proxy source");
    sourceLabel.htmlFor = "scan-proxy-source";
    const select = el("select");
    select.id = "scan-proxy-source";
    select.addEventListener("change", () => {
      settingsProxySource = select.value;
      refreshProxyScanControl(module);
    });
    append(sourceField, sourceLabel, select);
    const secondWrap = el("div", null, "scan-second-pass");
    secondWrap.id = "scan-second-pass-wrap";
    const secondLabel = el("label", null, "checkbox");
    const second = el("input");
    second.type = "checkbox";
    second.id = "scan-second-pass";
    second.checked = settingsSecondPass;
    second.addEventListener("change", () => { settingsSecondPass = second.checked; });
    append(secondLabel, second, el("span", "Second proxy confirmation pass"));
    secondWrap.appendChild(secondLabel);
    secondWrap.appendChild(el("p", "Ports that reach the confirmation threshold are checked again with fresh proxies using the same Proxy attempts and Confirmations required. Applies to tcp.connect.", "muted field-hint"));
    const hint = el("p", null, "muted field-hint");
    hint.id = "scan-use-proxies-hint";
    append(wrap, label, sourceField, secondWrap, hint);
    fillProxySourceOptions(select);
    return wrap;
  }

  function openScanDialog(module, action) {
    const subdomainSettings = module.id === "subdomains" && action === "settings";
    $("#scan-module-dialog").classList.toggle("scan-subdomain-settings", subdomainSettings);
    settingsModule = action === "settings" ? module : null;
    settingsTargetIds = new Set(savedTargetIds(module));
    settingsUseProxies = module.id === "ports" && action === "settings" ? savedProxyScan(module) : false;
    settingsProxySource = module.id === "ports" && action === "settings" ? savedProxySource(module) : "combined";
    settingsSecondPass = module.id === "ports" && action === "settings" ? savedSecondPass(module) : true;
    $("#scan-dialog-title").textContent = `${module.title} · ${action === "settings" ? "Settings" : "Information"}`;
    $("#scan-settings-error").textContent = "";
    const content = $("#scan-dialog-content");
    content.replaceChildren(el("p", module.description, "muted"));
    $("#apply-scan-settings").hidden = action !== "settings";
    if (action === "info") {
      content.appendChild(el("p", `Planned tools · ${module.planned}`, "scan-planned"));
    } else {
      content.appendChild(el("p", module.id === "subdomains" ? "DNS names are taken from the approved Scope of this project."
        : module.id === "assets" ? "Uses all current Assets and their DNS names and IP addresses. Scope controls permissions."
        : "Choose hosts from project Assets. Scope controls permissions.", "muted"));
      if (!["subdomains", "assets"].includes(module.id)) {
        const targets = el("div", null, "scan-target-controls");
        const choose = el("button", "Select hosts"); choose.type = "button";
        choose.disabled = scanning || state.me?.role === "viewer";
        choose.addEventListener("click", () => openTargetPicker(module));
        const summary = el("span", "", "muted"); summary.id = "scan-target-summary";
        append(targets, choose, summary); content.appendChild(targets); updateTargetSummary();
      }
      if (module.id === "assets") {
        const toggle = el("input"); toggle.type = "checkbox"; toggle.id = "discovery-http-setting";
        toggle.checked = state.discoveryHttpEnrichment; toggle.disabled = scanning || state.me?.role === "viewer";
        const label = el("label", null, "checkbox"); append(label, toggle, el("span", "Active HTTP enrichment"));
        content.appendChild(label);
        content.appendChild(el("p", "Disabled by default. Enable to send HTTP requests in addition to passive enrichment and DNS verification.", "muted field-hint"));
      }
      if (module.id === "ports" && action === "settings") {
        content.appendChild(proxyScanControl(module));
        refreshProxyScanControl(module);
        loadProxyAvailability(true).then(() => {
          if (settingsModule?.id !== module.id || !$("#scan-module-dialog").open) return;
          refreshProxyScanControl(module);
        }).catch((error) => {
          const hint = $("#scan-use-proxies-hint");
          if (hint && settingsModule?.id === module.id) hint.textContent = `Could not load SOCKS sources. ${error.message}`;
        });
      }
      if (module.id === "ports") {
        content.appendChild(el("p", "Engines: Native TCP connect (tcp.connect) and Nmap profile (nmap.profile). Select one or both below.", "muted field-hint"));
      }
      const tasks = moduleTasks(module);
      if (!tasks.length) content.appendChild(el("p", "No implemented tasks are available for this module yet.", "empty"));
      for (const task of tasks) {
        const section = el("fieldset", null, "scan-task-settings");
        const legend = el("legend");
        const choiceLabel = el("label", null, "checkbox");
        const choice = el("input");
        choice.type = "checkbox";
        choice.dataset.scanTask = task.name;
        choice.checked = scanChoices.get(module.id)?.has(task.name) || false;
        choice.disabled = !task.available || scanning || state.me?.role === "viewer";
        append(choiceLabel, choice, el("span", task.title), el("span", ` ${task.name}`, "muted task-id"));
        legend.appendChild(choiceLabel);
        section.appendChild(legend);
        if (task.unavailable_reason) section.appendChild(el("p", task.unavailable_reason, "muted"));
        const fields = el("div", null, "scan-task-fields");
        fields.hidden = !choice.checked || !task.available;
        choice.addEventListener("change", () => { fields.hidden = !choice.checked; });
        const params = defaultScanParams(task);
        if (task.name === "subdomains.subfinder") fields.appendChild(el("p", "Subfinder discovers subdomains by querying public online sources, then verifies A/AAAA before adding them to Assets.", "muted field-hint"));
        if (task.name === "subdomains.discover") fields.appendChild(el("p", "Source: Cert Spotter (Certificate Transparency). Finds names published in TLS certificates, then verifies A/AAAA before adding them to Assets.", "muted field-hint"));
        if (task.name === "dns.records") fields.appendChild(el("p", "Query DNS records for names in project Scope. This does not discover subdomains by guessing names. Leave record types empty to query A, AAAA, CNAME, MX, NS and TXT.", "muted field-hint"));
        for (const [key, property] of scanSettingProperties(task)) {
          if (hiddenScanField(task, key)) continue;
          const field = el("div", null, "field");
          field.classList.add(`scan-setting-${key}`);
          if (property.type === "integer") field.classList.add("scan-setting-number");
          if (property.type === "array" && !property.items?.enum) field.classList.add("scan-setting-wide");
          const id = `scan-setting-${task.name.replaceAll(".", "-")}-${key}`;
          const label = el("label", scanFieldLabels[key] || key);
          label.htmlFor = id; label.id = `${id}-label`;
          let input;
          if (property.type === "array" && property.items?.enum && key !== "sources") {
            const disabled = scanning || state.me?.role === "viewer";
            const menu = scanMultiSelect(task, key, property, params[key] ?? property.default, id, disabled);
            label.addEventListener("click", () => menu.querySelector("summary").focus());
            append(field, label, menu); fields.appendChild(field);
            continue;
          } else if (key === "sources" && ["reverse.ip", "urls.passive"].includes(task.name)) {
            const archive = task.name === "urls.passive";
            const labels = archive
              ? { wayback: "Wayback CDX (built-in)", commoncrawl: "Common Crawl (built-in)", urlscan: "urlscan.io", virustotal: "VirusTotal (Premium API)", gau: "gau + urlscan.io", waybackurls: "waybackurls" }
              : { ptr: "PTR", shodan_internetdb: "Shodan InternetDB" };
            const choices = el("fieldset", null, "source-choices");
            choices.appendChild(el("legend", "Sources"));
            for (const value of property.items.enum.filter((source) => source in labels)) {
              const option = el("input");
              option.type = "checkbox"; option.dataset.scanParam = key; option.dataset.task = task.name; option.dataset.scanValue = value;
              option.checked = (params.sources ?? property.default)?.includes(value) || false;
              option.disabled = scanning || state.me?.role === "viewer" || (!archive && !state.providers[value]?.available);
              const label = el("label", null, "checkbox");
              append(label, option, el("span", labels[value]));
              choices.appendChild(label);
            }
            if (archive) {
              choices.appendChild(el("p", "Add API keys in Settings → API. urlscan.io also works without a key. VirusTotal requires Premium API access.", "muted field-hint"));
              const missing = ["gau", "waybackurls"].filter((source) => !property.items.enum.includes(source));
              if (missing.length) choices.appendChild(el("p", `Install and configure to use: ${missing.join(", ")}.`, "muted field-hint"));
            } else choices.appendChild(el("p", "Censys is used automatically when configured in Settings.", "muted field-hint"));
            fields.appendChild(choices);
            continue;
          } else if (property.enum) {
            input = el("select");
            for (const option of property.enum) {
              const list = key === "wordlist" ? state.dnsWordlists.find(({ id }) => id === option) : null;
              const label = list ? `${list.name} (${countLabel.format(list.entries)} entries)` : key === "resolver" ? ({dedicated:`Dedicated DNS (${task.limits?.resolver || "installation default"})`,system:"System DNS"}[option] || option) : option;
              input.appendChild(new Option(label, option));
            }
            input.value = property.enum.includes(params[key]) ? params[key] : property.default ?? property.enum[0];
          } else {
            input = el(property.type === "array" && property.items?.type !== "integer" ? "textarea" : "input");
            if (property.type === "boolean") {
              input.type = "checkbox";
              input.checked = params[key] ?? key === "resolve";
            } else {
              if (property.type === "integer") { input.type = "number"; input.min = property.minimum ?? 0; if (property.maximum !== undefined) input.max = property.maximum; }
              const defaultValue = property.default ?? (property.type === "integer" ? task.limits?.[key === "limit" ? "max_urls" : key] : undefined);
              input.value = Array.isArray(params[key]) ? params[key].join(input.tagName === "TEXTAREA" ? "\n" : ", ") : params[key] ?? defaultValue ?? "";
              if (input.tagName === "TEXTAREA") input.rows = 2;
              input.placeholder = task.params_schema.required?.includes(key) ? "Required" : property.type === "integer" ? "Default" : "Use task defaults";
            }
          }
          input.id = id;
          input.dataset.scanParam = key;
          input.dataset.task = task.name;
          input.disabled = scanning || state.me?.role === "viewer";
          if (property.type === "boolean") {
            label.textContent = "";
            label.className = "checkbox";
            append(label, input, el("span", scanFieldLabels[key] || key));
            field.appendChild(label);
          } else {
            if (key === "ports") {
              const preset = el("select"); preset.setAttribute("aria-label", `Port preset for ${task.title}`);
              const presets = { common: "22, 80, 443, 445, 3389, 8080, 8443", web: "80, 443, 8000, 8080, 8443, 8888", range: "1-1000" };
              preset.append(new Option("Common services", "common"), new Option("Web services", "web"), new Option("Ports 1–1000", "range"), new Option("Custom ports", "custom"));
              if (!input.value) input.value = presets.common;
              preset.value = Object.keys(presets).find((key) => presets[key].replaceAll(" ", "") === input.value.replaceAll(" ", "")) || "custom";
              preset.addEventListener("change", () => { if (presets[preset.value]) input.value = presets[preset.value]; });
              input.addEventListener("input", () => { preset.value = "custom"; });
              preset.disabled = input.disabled;
              append(field, label, preset, input);
            } else append(field, label, input);
          }
          const help = {
            wordlist: "Upload additional DNS wordlists in Settings → WordList.",
            concurrency: "Parallel names in one dnsx process.",
            rate_limit: "Maximum outgoing DNS requests per second for this wordlist. A and AAAA count separately.",
            resolver: "Dedicated uses the installation’s wordlist DNS server. System uses system DNS.",
            proxy_attempts: "Distinct proxies tried per port or target when SOCKS is enabled.",
            proxy_confirmations: "Successful proxies required before a port is reported open.",
            ports: "Comma-separated ports or ranges, e.g. 22,80,443,8000-8100. Maximum 1024 ports.",
          };
          if (help[key]) {
            const hint = el("p", help[key], "muted field-hint");
            hint.id = `${id}-hint`;
            input.setAttribute("aria-describedby", hint.id);
            field.appendChild(hint);
          }
          if (key === "resolve") field.appendChild(el("p", "Check discovered subdomains for A/AAAA records and add resolving names and their IPs to Assets. Names without addresses are recorded in the job artifact. Scope exclusions apply.", "muted field-hint"));
          if (property.type === "array") {
            field.appendChild(el("p", property.items?.enum ? `Options: ${property.items.enum.join(", ")}. One per line or separated by commas.`
              : "One per line or separated by commas.", "muted field-hint"));
          }
          fields.appendChild(field);
        }
        section.appendChild(fields);
        if (!subdomainSettings && Object.keys(task.limits || {}).length) section.appendChild(scanExecutionLimits(task));
        content.appendChild(section);
      }
    }
    updateProxyParamFields();
    $("#apply-scan-settings").disabled = scanning || state.me?.role === "viewer" || !moduleTasks(module).some((task) => task.available);
    $("#scan-module-dialog").showModal();
  }

  function parsePortList(value) {
    const ports = [];
    for (const part of value.split(/[,\n]+/).map((item) => item.trim()).filter(Boolean)) {
      const range = part.match(/^(\d+)\s*-\s*(\d+)$/);
      if (range) {
        const start = Number(range[1]);
        const end = Number(range[2]);
        if (!Number.isInteger(start) || !Number.isInteger(end) || start > end) {
          throw new Error("Enter a valid port range such as 1-1000.");
        }
        for (let port = start; port <= end; port += 1) {
          ports.push(port);
          if (ports.length > 1024) throw new Error("Enter at most 1024 TCP ports.");
        }
      } else {
        ports.push(Number(part));
      }
    }
    return ports;
  }

  function readTaskParams(task) {
    const params = {};
    for (const input of $$("#scan-dialog-content [data-scan-param]").filter((node) => node.dataset.task === task.name)) {
      const key = input.dataset.scanParam;
      const schema = task.params_schema.properties[key];
      if (input.dataset.scanValue) {
        params[key] = $$("#scan-dialog-content [data-scan-value]").filter((node) => node.dataset.task === task.name && node.dataset.scanParam === key && node.checked).map((node) => node.dataset.scanValue);
        if (!params[key].length && key === "sources") throw new Error(task.name === "urls.passive" ? "Select at least one URL source." : "Select at least one Discovery source.");
        continue;
      }
      if (schema.type === "boolean") { params[key] = input.checked; continue; }
      if (!input.value.trim()) {
        if (task.params_schema.required?.includes(key)) throw new Error(`${scanFieldLabels[key] || key} is required.`);
        continue;
      }
      if (schema.type === "array") {
        if (schema.items?.type === "integer") {
          params[key] = parsePortList(input.value);
          if (params[key].length > 1024) throw new Error("Enter at most 1024 TCP ports.");
          if (params[key].some((value) => !Number.isInteger(value) || value < 1 || value > 65535)) throw new Error("Enter valid TCP ports from 1 to 65535.");
        } else {
          const values = input.value.split(/[,\n]+/).map((value) => value.trim()).filter(Boolean);
          params[key] = values;
          if (schema.items?.enum && values.some((value) => !schema.items.enum.includes(value))) throw new Error(`Choose valid ${key} from the listed options.`);
        }
      } else if (schema.type === "integer") {
        params[key] = Number(input.value);
        if (!Number.isInteger(params[key]) || (schema.enum && !schema.enum.includes(params[key])) || params[key] < (schema.minimum ?? 0) || (schema.maximum && params[key] > schema.maximum)) throw new Error(`Invalid ${scanFieldLabels[key] || key}.`);
      } else params[key] = input.value.trim();
    }
    return params;
  }

  $("#close-scan-dialog").addEventListener("click", () => $("#scan-module-dialog").close());
  $("#cancel-scan-settings").addEventListener("click", () => $("#scan-module-dialog").close());
  $("#scan-settings-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      const choices = new Set();
      const updates = new Map();
      for (const task of moduleTasks(settingsModule).filter((task) => task.available)) {
        const choice = $$("#scan-dialog-content [data-scan-task]").find((node) => node.dataset.scanTask === task.name);
        if (choice.checked) { choices.add(task.name); updates.set(task.name, readTaskParams(task)); }
      }
      if (!choices.size) throw new Error("Select at least one available task.");
      for (const [, params] of updates) {
        if (params.proxy_attempts !== undefined || params.proxy_confirmations !== undefined) {
          const attempts = params.proxy_attempts ?? 3;
          const confirmations = params.proxy_confirmations ?? 2;
          if (confirmations > attempts) {
            throw new Error("Confirmations required cannot exceed Proxy attempts.");
          }
        }
      }
      if (settingsModule.id === "ports" && settingsUseProxies) {
        await loadProxyAvailability(true);
        const count = selectedProxyWorkingCount(state.proxyAvailability, settingsProxySource);
        if (!count) {
          throw new Error(settingsProxySource === "combined"
            ? "Combined results has no working proxies. Ask an administrator to run a check in Administration → SOCKS."
            : "The selected SOCKS list has no working proxies. Choose another source or run a check first.");
        }
        if (choices.has("nmap.profile") && !state.proxyAvailability?.proxychains_configured) {
          throw new Error("Nmap through SOCKS requires proxychains_path on the worker. Configure it or use tcp.connect only.");
        }
      }
      scanChoices.set(settingsModule.id, choices);
      for (const [name, params] of updates) scanParams.set(name, params);
      if (settingsModule.id === "assets") state.discoveryHttpEnrichment = $("#discovery-http-setting").checked;
      if (settingsModule.id === "ports") {
        rememberProxyScan(settingsModule, settingsUseProxies);
        rememberProxySource(settingsModule, settingsProxySource);
        rememberSecondPass(settingsModule, settingsSecondPass);
      }
      if (!["subdomains", "assets"].includes(settingsModule.id)) {
        targetSelections.set(settingsModule.id, new Set(settingsTargetIds));
        try { localStorage.setItem(`lastest.targets.${state.projectId}.${settingsModule.id}`, JSON.stringify([...settingsTargetIds])); } catch (_) {}
      }
      $("#scan-module-dialog").close();
      renderScanModules();
    } catch (error) { $("#scan-settings-error").textContent = error.message; }
  });

  $("#start-scanning-button").addEventListener("click", async () => {
    if (scanning || preparingScans || !requireProject() || state.me?.role === "viewer") return;
    const projectId = state.projectId;
    const tasks = new Map();
    let catalog;
    preparingScans = true;
    updateScanLaunch();
    try {
      catalog = await targetCatalog();
      if (projectId !== state.projectId) return;
      const needsAssets = [...selectedModules].some((id) => id !== "subdomains");
      if (needsAssets && !await ensureAssetReadiness(catalog)) return;
      if (!needsAssets && (state.scope?.status !== "approved" || !scopeScanDomains().length)) {
        $("#scan-error").textContent = "Add and approve DNS names in Scope before Subdomain Enumeration.";
        return;
      }
      const portsModule = scanModules.find((module) => module.id === "ports");
      const useProxies = selectedModules.has("ports") && savedProxyScan(portsModule);
      const proxySource = useProxies ? savedProxySource(portsModule) : "combined";
      const secondPass = useProxies && savedSecondPass(portsModule);
      if (useProxies) {
        await loadProxyAvailability(true);
        const count = selectedProxyWorkingCount(state.proxyAvailability, proxySource);
        if (!count) {
          openScanDialog(portsModule, "settings");
          $("#scan-settings-error").textContent = proxySource === "combined"
            ? "Combined results has no working proxies. Ask an administrator to run a check in Administration → SOCKS."
            : "The selected SOCKS list has no working proxies. Choose another source or run a check first.";
          return;
        }
        if (scanChoices.get("ports")?.has("nmap.profile") && !state.proxyAvailability?.proxychains_configured) {
          openScanDialog(portsModule, "settings");
          $("#scan-settings-error").textContent = "Nmap through SOCKS requires proxychains_path on the worker. Configure it or use tcp.connect only.";
          return;
        }
      }
      const assetsById = new Map(catalog.items.map((row) => [row.id, row]));
      for (const module of scanModules.filter((item) => selectedModules.has(item.id))) {
        let assetIds;
        if (module.id !== "subdomains") {
          assetIds = module.id === "assets" ? catalog.items.map((row) => row.id) : [...savedTargetIds(module)];
          const rows = assetIds.map((id) => assetsById.get(id));
          if (!assetIds.length || rows.some((row) => !row || !targetEligible(row, module))) {
            openScanDialog(module, "settings");
            $("#scan-settings-error").textContent = module.id === "http" ? "Select hosts with collected URLs. Run Web Crawling first if no URLs are available." : "Select and save hosts from Assets before starting this module.";
            return;
          }
        }
        for (const task of moduleTasks(module).filter((item) => item.available && scanChoices.get(module.id)?.has(item.name))) {
          const params = defaultScanParams(task);
          if (module.id === "ports") {
            delete params.proxy_profile;
            delete params.use_combined_proxies;
            delete params.proxy_list_id;
            if (useProxies) {
              const attempts = params.proxy_attempts ?? state.proxyAvailability?.proxy_attempts ?? 3;
              const confirmations = params.proxy_confirmations ?? state.proxyAvailability?.proxy_confirmations ?? 2;
              if (confirmations > attempts) {
                openScanDialog(portsModule, "settings");
                $("#scan-settings-error").textContent = "Confirmations required cannot exceed Proxy attempts.";
                return;
              }
              if (proxySource === "combined") params.use_combined_proxies = true;
              else params.proxy_list_id = proxySource;
              if (task.name === "tcp.connect") params.second_pass = secondPass;
              else delete params.second_pass;
            } else {
              delete params.proxy_attempts;
              delete params.proxy_confirmations;
              delete params.second_pass;
            }
          }
          const runs = task.name === "dns.wordlist" ? scopeScanDomains().map((domain) => ({ ...params, domain })) : [params];
          for (const run of runs) {
            if (module.id === "assets") {
              const chain = { preset: "asset_discovery", asset_ids: assetIds, sources: run.sources, use_configured_censys: true, http_enrichment: state.discoveryHttpEnrichment };
              tasks.set(JSON.stringify(chain), { task_type: "asset_discovery", params: chain });
            } else tasks.set(JSON.stringify({ task_type: task.name, params: run, asset_ids: assetIds }), { task_type: task.name, params: run, asset_ids: assetIds });
          }
        }
      }
    } catch (error) { if (projectId === state.projectId) $("#scan-error").textContent = error.message; return; }
    finally { preparingScans = false; updateScanLaunch(); }
    if (!tasks.size) return;
    scanning = true;
    renderScanModules();
    $("#scan-error").textContent = "";
    const submitted = [];
    try {
      for (const { task_type, params, asset_ids } of [...tasks.values()].sort((a,b) => Number(a.task_type === "dns.wordlist") - Number(b.task_type === "dns.wordlist"))) {
        const fingerprint = JSON.stringify({ projectId, task_type, params, asset_ids });
        if (!submissionKeys.has(fingerprint)) {
          const bytes = crypto.getRandomValues(new Uint8Array(16));
          submissionKeys.set(fingerprint, Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(""));
        }
        const chain = task_type === "asset_discovery";
        await api(`/api/projects/${encodeURIComponent(projectId)}/${chain ? "chains" : "jobs"}`, {
          method: "POST", body: chain ? { ...params, idempotency_key: submissionKeys.get(fingerprint) }
            : { task_type, params, asset_ids, idempotency_key: submissionKeys.get(fingerprint) },
        });
        submitted.push(task_type);
      }
      submissionKeys.clear();
      if (state.projectId === projectId) {
        selectedModules.clear();
        notice(`Submitted ${submitted.length} ${submitted.length === 1 ? "job" : "jobs"} (${[...new Set(submitted)].join(", ")}).`, "success");
      }
    } catch (error) {
      if (state.projectId === projectId) {
        $("#scan-error").textContent = `${submitted.length} jobs submitted. ${error.message} Retry to continue without duplicating submitted jobs.`;
      }
    } finally {
      scanning = false;
      renderScanModules();
      if (state.projectId === projectId) {
        invalidateJobResults();
        await refreshAndPoll();
      }
    }
  });

  $("#user-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    $("#user-error").textContent = "";
    try {
      await api("/api/users", {
        method: "POST",
        body: {
          username: $("#user-username").value,
          password: $("#user-password").value,
          role: $("#user-role").value,
        },
      });
      $("#user-form").reset();
      await reloadAdmin();
    } catch (error) {
      $("#user-error").textContent = error.message;
    }
  });

  $("#export-json-button").addEventListener("click", () => downloadReport("json"));
  $("#export-csv-button").addEventListener("click", () => downloadReport("csv"));

  let assetsSearchTimer;
  let candidatesSearchTimer;
  $("#assets-search").addEventListener("input", (event) => {
    state.assetsQuery = event.target.value;
    searchAssets();
  });
  for (const [id, key] of [["assets-filter-technology", "technology"], ["assets-filter-provider", "provider"], ["assets-filter-category", "category"]]) {
    $(`#${id}`).addEventListener("input", (event) => {
      state.assetFilters[key] = event.target.value.trim();
      searchAssets();
    });
  }
  $("#candidates-search").addEventListener("input", (event) => {
    state.candidatesQuery = event.target.value;
    state.candidatesOffset = 0;
    invalidateResources("candidates");
    state.candidatesLoading = true;
    updateCandidatesStatus();
    clearTimeout(candidatesSearchTimer);
    candidatesSearchTimer = setTimeout(() => {
      if (currentSection() === "assets/candidates") loadCandidates();
    }, 200);
  });
  function searchAssets() {
    state.assetsOffset = 0;
    invalidateResources("assets");
    state.assetsLoading = true;
    updateAssetsStatus();
    clearTimeout(assetsSearchTimer);
    assetsSearchTimer = setTimeout(() => {
      if (currentSection() === "assets/hosts") loadAssets();
    }, 200);
  }
  for (const [id, key] of [["candidates-source", "source"], ["candidates-dns", "dns_status"], ["candidates-ip-match", "ip_match"], ["candidates-scope", "scope_status"], ["candidates-confidence", "confidence"], ["candidates-interest", "interest"]]) {
    $(`#${id}`).addEventListener("change", (event) => {
      state.candidateFilters[key] = event.target.value;
      state.candidatesOffset = 0;
      loadCandidates();
    });
  }
  $("#candidates-previous").addEventListener("click", () => { state.candidatesOffset = Math.max(0, state.candidatesOffset - 10); loadCandidates(); });
  $("#candidates-next").addEventListener("click", () => { state.candidatesOffset += 10; loadCandidates(); });
  for (const format of ["json", "csv"]) $("#candidates-export-" + format).addEventListener("click", () => downloadCandidates(format));
  $("#close-candidate-detail").addEventListener("click", () => $("#candidate-detail-dialog").close());
  $("#close-asset-detail").addEventListener("click", () => $("#asset-detail-dialog").close());
  $("#ports-status").addEventListener("change", () => {
    state.portsOffset = 0;
    state.ports = null;
    markForRender(renderPorts);
    loadPorts();
  });
  $("#ports-previous").addEventListener("click", () => {
    state.portsOffset = state.ports.offset - state.ports.limit;
    loadPorts();
  });
  $("#ports-next").addEventListener("click", () => {
    state.portsOffset = state.ports.offset + state.ports.limit;
    loadPorts();
  });
  $("#candidate-add-scope").addEventListener("click", addCandidateToScope);
  $("#assets-previous").addEventListener("click", () => { state.assetsOffset = Math.max(0, state.assetsOffset - 10); loadAssets(); });
  $("#assets-next").addEventListener("click", () => { state.assetsOffset += 10; loadAssets(); });
  for (const format of ["txt", "csv"]) $("#assets-export-" + format).addEventListener("click", () => downloadAssets(format));
  $("#cancel-delete-asset").addEventListener("click", () => $("#delete-asset-dialog").close());
  $("#delete-asset-dialog").addEventListener("cancel", (event) => { if (state.assetDeleting) event.preventDefault(); });
  $("#delete-asset-dialog").addEventListener("close", () => { state.deleteAsset = null; });
  $("#delete-asset-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const row = state.deleteAsset;
    if (!row || state.assetDeleting) return;
    state.assetDeleting = true;
    $("#confirm-delete-asset").disabled = true;
    $("#cancel-delete-asset").disabled = true;
    $("#delete-asset-error").textContent = "";
    try {
      await api(`/api/projects/${encodeURIComponent(row.projectId)}/assets/${encodeURIComponent(row.id)}`, { method: "DELETE" });
      $("#delete-asset-dialog").close();
      if (row.projectId === state.projectId) {
        invalidateResources("assets", "asset-urls", "ports", "dashboard", "candidates");
        await refreshAndPoll();
      }
      notice(row.kind === "host" ? "Host deleted. IP records are preserved." : "IP address deleted.", "info");
    } catch (error) {
      if ($("#delete-asset-dialog").open) $("#delete-asset-error").textContent = error.message;
      else notice(`Asset deleted, but the view could not be refreshed: ${error.message}`, "error");
    }
    finally {
      state.assetDeleting = false;
      $("#confirm-delete-asset").disabled = false;
      $("#cancel-delete-asset").disabled = false;
      if (row.projectId === state.projectId) markForRender(renderAssets);
    }
  });

  window.addEventListener("hashchange", route);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) stopPolling();
    else refreshAndPoll();
  });

  boot();
})();
