"use strict";

const el = id => document.getElementById(id);
const text = (id, value) => { el(id).textContent = value; };
const workspace = el("workspace");
const admin = workspace.dataset.admin === "true";
const allTabs = Array.from(document.querySelectorAll('[role="tab"]'));
for (const tab of allTabs) tab.hidden = !admin && Object.hasOwn(tab.dataset, "manage");
let tabs = allTabs.filter(tab => !tab.hidden);
const review = el("review");
const editor = el("editor");
const theme = el("theme");
let snapshot;
let settings;
let loadingSettings = false;
let needsReload = false;
let saving = false;
let expired = false;
let staleTimer;

function setTheme(dark) {
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  theme.setAttribute("aria-pressed", String(dark));
  theme.title = dark ? "Switch to light mode" : "Switch to dark mode";
}
setTheme(document.documentElement.dataset.theme === "dark");
theme.onclick = () => {
  setTheme(theme.getAttribute("aria-pressed") !== "true");
  try { localStorage.setItem("ssf.theme", document.documentElement.dataset.theme); } catch {}
};

function selectTab(name) {
  if (admin && name !== "hook" && listener) stopListening();
  const active = tabs.find(tab => tab.getAttribute("aria-controls") === name) || tabs[0];
  for (const tab of tabs) {
    const selected = tab === active;
    tab.setAttribute("aria-selected", String(selected));
    tab.tabIndex = selected ? 0 : -1;
    el(tab.getAttribute("aria-controls")).hidden = !selected;
  }
  text("title", active.textContent.trim());
  text("subtitle", {
    overview:"Monitor service health and recent activity.",
    stream:"Manage the destination and events delivered to your receiver.",
    hook:"Configure event intake and check the Authentik connection.",
    deliveries:"Monitor delivery attempts and queued events.",
    directory:"Manage Apple directory synchronization.",
    access:"Manage console authentication and access groups."
  }[active.getAttribute("aria-controls")]);
  if (!el("directory").hidden && admin && !settings && !expired && snapshot) void loadSettings();
}
for (const [index, tab] of tabs.entries()) {
  tab.onclick = () => {
    if (admin && step >= 0) guide(-1);
    const name = tab.getAttribute("aria-controls");
    selectTab(name);
    if (location.hash !== "#" + name) {
      try { history.replaceState(null, "", "#" + name); } catch { location.hash = name; }
    }
  };
  tab.onkeydown = event => {
    const keys = {ArrowLeft: index - 1, ArrowRight: index + 1, Home: 0, End: tabs.length - 1};
    if (!Object.hasOwn(keys, event.key)) return;
    event.preventDefault();
    const target = tabs[(keys[event.key] + tabs.length) % tabs.length];
    target.focus({preventScroll:true});
    target.click();
    target.scrollIntoView({block:"nearest",inline:"nearest"});
  };
}
window.addEventListener("hashchange", () => {
  const page = location.hash.slice(1);
  if (admin && step >= 0) guide(-1);
  selectTab(page);
});
for (const link of document.querySelectorAll('.status-row a[href^="#"]')) {
  link.onclick = event => {
    event.preventDefault();
    const target = el("tab-" + link.hash.slice(1));
    target.click();
    target.focus();
  };
}

function endSession() {
  if (expired) return;
  expired = true;
  if (admin) stopListening();
  el("setup").hidden = true;
  for (const input of document.querySelectorAll('input[type="password"]')) input.value = "";
  clearTimeout(staleTimer);
  if (review.open) review.close();
  el("snapshot").hidden = el("refresh").hidden = el("logout").hidden = true;
  el("notice").hidden = document.querySelector(".tabs").hidden = true;
  el("login").hidden = false;
  text("title", "Session ended");
  text("freshness", "");
  if (admin && syncRunning) {
    text("notice", "Sync outcome unknown. Apple may already have changed accounts. After signing in, check Apple Business Manager and history before retrying.");
    el("notice").hidden = false;
  }
}

async function request(endpoint, changes) {
  const options = {cache: "no-store", redirect: "error", signal: AbortSignal.timeout(endpoint === "sync" ? 300000 : 25000)};
  if (changes) {
    options.method = "PATCH";
    options.headers = {"Content-Type": "application/json", "X-CSRF-Token": el("logout").elements.csrf.value};
    options.body = JSON.stringify(changes);
  }
  const response = await fetch(workspace.dataset[endpoint], options);
  if (response.status === 401) endSession();
  if (!response.ok) throw Object.assign(new Error("Console request failed"), {status: response.status});
  return response.json();
}

const timestamp = new Intl.DateTimeFormat(undefined, {month:"short", day:"numeric", hour:"2-digit", minute:"2-digit"});
const clock = new Intl.DateTimeFormat(undefined, {hour:"2-digit", minute:"2-digit"});
const date = (value, fallback = "No record") => value == null ? fallback : timestamp.format(value * 1000);
function age(seconds) {
  if (seconds < 60) return "< 1 min";
  if (seconds < 3600) return Math.floor(seconds / 60) + " min";
  if (seconds < 86400) return Math.floor(seconds / 3600) + " h";
  return Math.floor(seconds / 86400) + " d";
}
function badge(node, label, tone = "") {
  node.className = "badge " + tone;
  node.textContent = label;
}
const outcomes = {
  delivered:"Accepted", cancelled:"Cancelled", blocked_decryption:"Blocked · key",
  blocked_invalid:"Blocked · invalid event", blocked_receiver:"Blocked · receiver",
  retry_timeout:"Retry · timeout", retry_error:"Retry · error", retry_failed:"Retry · failed",
  ok:"Complete", partial:"Partial", failed:"Failed"
};

function outcomeTone(result) {
  if (result === "ok" || result === "delivered") return "good";
  return result === "cancelled" ? "" : "warn";
}

function showHistory(id, entries, empty) {
  const list = el(id);
  list.replaceChildren();
  if (!entries.length) {
    const row = document.createElement("li");
    row.className = "empty";
    row.textContent = empty;
    list.append(row);
  }
  for (const [stamp, item] of entries) {
    const row = document.createElement("li");
    const status = document.createElement("span");
    const detail = document.createElement("span");
    const when = document.createElement("time");
    const result = item.status || item;
    badge(status, outcomes[result], outcomeTone(result));
    detail.textContent = item.status ? "Directory sync" : "Event delivery";
    if (id === "runs") {
      detail.textContent = [item.created + " created", item.updated + " updated", item.skipped + " skipped",
        item.conflicts + " conflicts", item.errors + " errors"].join(" · ");
    }
    when.dateTime = new Date(stamp * 1000).toISOString();
    when.textContent = date(stamp);
    row.append(detail, status, when);
    list.append(row);
  }
}

function showStream(data) {
  const enabled = data.stream === "enabled";
  const states = {enabled:"Enabled", paused:"Paused", disabled:"Disabled", null:"Not registered"};
  badge(el("state"), states[data.stream], enabled ? "good" : "warn");
  let help = "Event delivery is disabled.";
  if (!data.stream) help = "Connect a receiver to deliver security events.";
  else if (enabled) help = "Last receipt · " + date(data.last_accepted_at, "None yet");
  else if (data.stream === "paused") help = "Events queue until delivery resumes.";
  text("stream-help", help);
}

function showQueue(data) {
  const used = data.pending + data.blocked;
  const full = used >= data.capacity;
  let label = "Empty";
  if (full) label = "Queue full";
  else if (data.blocked) label = "Needs attention";
  else if (used) label = "Pending";
  badge(el("queue-state"), label, full || data.blocked ? "warn" : "");
  text("queue-help", data.pending + " pending · " + data.blocked + " blocked");
  text("pending", data.pending);
  text("blocked", data.blocked);
  el("blocked").classList.toggle("warn", !!data.blocked);
  text("oldest", data.oldest_pending_at === null ? "None" : age(data.observed_at - data.oldest_pending_at));
  const due = data.next_retry_at;
  text("retry", due !== null && due <= data.observed_at ? "Due now" : date(due, "None scheduled"));
  text("capacity", used.toLocaleString() + " of " + data.capacity.toLocaleString() + " queue slots used");
  text("accepted", "Last confirmed receipt across all streams · " + date(data.last_accepted_at, "None yet"));
}

function directoryHelp(data) {
  if (!data.scim_enabled) return "Set the Apple and Authentik credentials in the deployment to enable sync.";
  if (!admin) return "Only administrators can change this connection.";
  if (!data.apple_grant_stored) return "Check the user scope first. SSF starts a sync after authorization.";
  if (data.last_sync?.reason === "authorization_failed") return "Apple rejected the last sync. Check authorization.";
  return "";
}

function showDirectoryBadges(data) {
  const run = data.last_sync;
  const stored = data.apple_grant_stored;
  const ready = data.scim_enabled;
  let grant = "Not configured";
  let grantTone = "";
  let syncTone = "";
  let syncLabel = grant;
  if (ready) {
    grant = stored ? "Authorization stored" : "Authorization required";
    grantTone = stored ? "good" : "warn";
    syncLabel = grant;
    if (stored) syncLabel = run ? outcomes[run.status] : "No runs";
    syncTone = stored && run?.status === "ok" ? "good" : "warn";
  }
  badge(el("grant"), grant, grantTone);
  badge(el("sync"), syncLabel, syncTone);
}

function showDirectory(data) {
  showDirectoryBadges(data);
  const stored = data.apple_grant_stored;
  text("sync-help", "Current grant · " + date(data.last_sync_at, "No sync yet"));
  text("open-directory", admin ? "Manage sync" : "View sync");
  text("ran", date(data.last_sync_at));
  text("complete", date(data.last_complete_at));
  text("next", date(data.next_sync_at, "Not scheduled"));
  const help = directoryHelp(data);
  text("connection-help", help);
  el("apple-actions").hidden = !el("apple");
  el("connection-help").hidden = !help;
  if (el("authorize")) {
    text("authorize", stored ? "Reauthorize Apple SCIM" : "Authorize Apple SCIM");
    el("authorize").classList.toggle("primary", !stored);
  }
}

function showData(data) {
  showStream(data);
  showQueue(data);
  showDirectory(data);
  showHistory("attempts", data.deliveries, "No delivery attempts recorded.");
  showHistory("runs", data.syncs, "No completed sync runs yet.");
  const recent = [...data.syncs, ...data.deliveries].sort((a,b) => b[0] - a[0]).slice(0, 5);
  showHistory("activity", recent, "Activity will appear after the first delivery or sync.");
}

async function refresh() {
  if (expired || el("refresh").disabled) return;
  el("refresh").disabled = true;
  el("notice").hidden = true;
  clearTimeout(staleTimer);
  text("freshness", "Refreshing…");
  try {
    const data = await request("overview");
    if (expired) return;
    showData(data);
    const first = !snapshot;
    snapshot = data;

    text("freshness", "Updated " + clock.format(data.observed_at * 1000));
    staleTimer = setTimeout(() => text("freshness", "Out of date"), 60000);
    if (admin && !operating && !review.open) await loadConnections(first);
    if (expired) return;
    el("snapshot").hidden = false;
    if (admin && !el("directory").hidden && !dirty() && !saving && !review.open) {
      await loadSettings();
    }
  } catch {
    if (expired) return;
    text("freshness", snapshot ? "Out of date" : "Unavailable");
    text("notice", "Could not load service data. Use Refresh to try again.");
    el("notice").hidden = false;
  } finally {
    el("refresh").disabled = false;
  }
}
el("refresh").onclick = refresh;

const labels = {
  group_id:"Users to sync", sync_interval:"Interval", update_mode:"Account updates",
  allow_username_recovery:"Link by username"
};
const recovery = el("allow_username_recovery");
const scope = el("scope");
const group = el("group_id");
const interval = el("sync_interval");
const unit = el("unit");
const mode = el("update_mode");
const hints = {
  patch_all:"Send only changed fields to Apple.",
  replace_all:"A full profile update can overwrite additional email addresses.",
  username_only:"Other differences will remain unresolved.",
  emails_only:"Other differences will remain unresolved.",
  external_id_only:"Other differences will remain unresolved."
};
function changes() {
  if (!settings) return {};
  const values = {
    group_id: scope.value === "all" ? null : group.value.trim().toLowerCase(),
    sync_interval: Number(interval.value) * Number(unit.value),
    update_mode: mode.value,
    allow_username_recovery: recovery.checked
  };
  return Object.fromEntries(Object.entries(values).filter(([field, value]) =>
    settings.sources[field] !== "environment" && settings.values[field] !== value));
}
function dirty() { return Object.keys(changes()).length > 0; }

function invalidateSettings() {
  settings = undefined;
  editor.hidden = true;
  if (el("authorize")) el("authorize").disabled = true;
}

function updateForm() {
  const hasGroup = scope.value === "group";
  el("group").hidden = !hasGroup;
  group.required = hasGroup;
  group.disabled = !hasGroup || scope.disabled;
  interval.max = Math.floor(2147483647 / Number(unit.value));
  text("mode-hint", hints[mode.value]);
  const edited = dirty();
  el("discard").hidden = !edited;
  el("save").disabled = saving || loadingSettings || needsReload || !edited;
  if (el("authorize")) {
    el("authorize").disabled = edited || saving || loadingSettings || !settings || needsReload;
    el("authorize").title = edited ? "Save or discard changes before authorizing" : "";
  }
  if (admin) { guideControls(); updateRecoveryControls(); }
  text("save-status", edited ? "Unsaved changes" : "");
}

function timeUnit(seconds) {
  if (seconds % 3600 === 0) return 3600;
  if (seconds % 60 === 0) return 60;
  return 1;
}

function populate(data) {
  needsReload = false;
  settings = data;
  const values = data.values;
  scope.value = values.group_id ? "group" : "all";
  group.value = values.group_id || "";
  const seconds = values.sync_interval;
  unit.value = String(timeUnit(seconds));
  interval.value = seconds / Number(unit.value);
  mode.value = values.update_mode;
  recovery.checked = values.allow_username_recovery;
  for (const field of Object.keys(labels)) {
    const source = data.sources[field];
    const locked = source === "environment";
    el(field).disabled = locked;
    const hint = el("source-" + field);
    hint.textContent = ({environment:"Locked by ENV",database:"Saved",default:"Default"})[source];
    hint.title = locked ? "APPLE_SCIM_" + field.toUpperCase() + " · Restart after changing ENV" : "";
  }
  scope.disabled = group.disabled;
  unit.disabled = interval.disabled;
  editor.hidden = false;
  el("settings-error").hidden = true;
  updateForm();
}

function settingsError(message) {
  text("settings-message", message);
  el("settings-error").hidden = false;
  if (!el("directory").hidden) el("settings-error").scrollIntoView({block:"nearest"});
}

async function loadSettings() {
  if (loadingSettings || saving || expired) return;
  loadingSettings = true;
  el("fields").disabled = el("reload").disabled = true;
  updateForm();
  try {
    const data = await request("settings");
    if (!expired) populate(data);
  } catch {
    needsReload = true;
    settingsError("Could not read the latest settings. Reload to try again.");
  } finally {
    loadingSettings = false;
    el("fields").disabled = el("reload").disabled = false;
    updateForm();
  }
}

function describe(name, value) {
  if (name === "group_id") return value || "All internal users";
  if (name === "sync_interval") {
    const divisor = timeUnit(value);
    return value / divisor + " " + {3600:"h",60:"min",1:"s"}[divisor];
  }
  if (name === "update_mode") return Array.from(mode.options).find(option => option.value === value).textContent;
  return value ? "On" : "Off";
}

function confirmAction(title, lines, consequence, action, callback) {
  text("review-title", title);
  el("changes").replaceChildren(...lines.map(line => {
    const li = document.createElement("li");
    li.textContent = line;
    return li;
  }));
  text("consequence", consequence);
  text("confirm", action);
  el("confirm").onclick = () => {
    review.close();
    callback();
  };
  review.showModal();
}
el("cancel").onclick = () => review.close();

async function save(patch) {
  saving = true;
  el("fields").disabled = el("discard").disabled = true;
  el("settings-error").hidden = true;
  updateForm();
  text("save-status", "Saving…");
  try {
    const data = await request("settings", patch);
    saving = false;
    populate(data);
    text("save-status", "Changes saved");
  } catch (error) {
    saving = false;
    needsReload = ![422, 429].includes(error.status);
    updateForm();
    const messages = {
      409:"Someone saved newer settings. Reload before editing again.",
      403:"Check permissions and deployment locks, then reload settings.",
      422:"Check the group UUID, interval and update mode.",
      429:"Too many requests. Wait a minute before trying again."
    };
    settingsError(messages[error.status] || "Save could not be confirmed. Reload to check the current values.");
  } finally {
    el("fields").disabled = el("discard").disabled = false;
  }
}

editor.oninput = editor.onchange = updateForm;
editor.onsubmit = event => {
  event.preventDefault();
  if (saving || loadingSettings || needsReload || !dirty() || !editor.reportValidity()) return;
  const patch = changes();
  const lines = Object.entries(patch).map(([field, value]) =>
    labels[field] + " · " + describe(field, settings.values[field]) + " → " + describe(field, value));
  const revision = settings.revision;
  const scopeChanged = Object.hasOwn(patch, "group_id");
  const warnings = ["These settings apply from the next sync."];
  if (scopeChanged) warnings.push(patch.group_id ? "Only members of this group will be included." :
    "This removes the group filter and includes all internal users.");
  if (patch.allow_username_recovery) warnings.push("Confirm that matching Apple accounts belong to the same users.");
  confirmAction("Review changes", lines, warnings.join(" "), scopeChanged ? "Confirm scope and save" : "Save changes",
    () => save({...patch, revision, confirm_scope:scopeChanged}));
};
el("discard").onclick = () => needsReload ? loadSettings() : populate(settings);
el("reload").onclick = async () => {
  if (dirty()) confirmAction("Reload settings?", [], "This discards your unsaved changes.", "Reload", loadSettings);
  else await loadSettings();
};
if (el("apple")) {
  el("apple").onsubmit = event => {
    event.preventDefault();
    if (!settings || dirty() || saving || loadingSettings || expired || needsReload) return;
    if (unsaved.size) return settingsError("Save or discard edits on other tabs before continuing to Apple.");
    confirmAction("Continue to Apple?", [
      "Users to sync · " + describe("group_id", settings.values.group_id),
      "Account updates · " + describe("update_mode", settings.values.update_mode)
    ], "Authorization starts a sync that can change Apple accounts.", "Continue to Apple",
      () => el("apple").submit());
  };
}
el("settings-panel").hidden = !admin;
document.querySelector(".columns").classList.toggle("viewer", !admin);
window.addEventListener("beforeunload", event => {
  if (!expired && (dirty() || (admin && unsaved.size))) {
    event.preventDefault();
  }
});
window.addEventListener("pageshow", event => { if (event.persisted) location.reload(); });
/* integrations */
selectTab(location.hash.slice(1));
window.addEventListener("DOMContentLoaded", refresh);
