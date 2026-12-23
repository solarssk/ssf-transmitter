"use strict";

const byId = id => document.getElementById(id);
const menu = byId("menu");
const theme = byId("theme");
const refresh = byId("refresh");
const notice = byId("notice");
const snapshot = byId("snapshot");
const navigation = byId("navigation");

function setMenu(open) {
  menu.closest("header").classList.toggle("open", open);
  menu.setAttribute("aria-expanded", String(open));
}
menu.onclick = () => setMenu(menu.getAttribute("aria-expanded") !== "true");
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && menu.getAttribute("aria-expanded") === "true") {
    setMenu(false);
    menu.focus();
  }
});
navigation.onclick = event => {
  if (event.target.closest("a")) setMenu(false);
};
function markSection() {
  const section = location.hash || "#overview";
  for (const link of navigation.querySelectorAll("a")) {
    if (link.hash === section) link.setAttribute("aria-current", "location");
    else link.removeAttribute("aria-current");
  }
  if (section === "#recovery") byId("recovery").open = true;
}
window.addEventListener("hashchange", markSection);
markSection();

function setDark(enabled) {
  document.documentElement.dataset.theme = enabled ? "dark" : "light";
  theme.setAttribute("aria-pressed", String(enabled));
}
setDark(matchMedia("(prefers-color-scheme: dark)").matches);
theme.onclick = () => setDark(theme.getAttribute("aria-pressed") !== "true");

function show(id, text, tone = "") {
  const element = byId(id);
  element.textContent = text;
  element.className = tone;
}

for (const link of [byId("attention"), byId("queue-link")]) {
  link.addEventListener("click", () => {
    if (link.hash === "#recovery") byId("recovery").open = true;
  });
}
const timeFormat = new Intl.DateTimeFormat(undefined, {dateStyle: "medium", timeStyle: "short"});
const date = (timestamp, fallback = "No record") =>
  timestamp === null ? fallback : timeFormat.format(timestamp * 1000);

function age(seconds) {
  if (seconds < 60) return "< 1 min";
  if (seconds < 3600) return Math.floor(seconds / 60) + " min";
  if (seconds < 86400) return Math.floor(seconds / 3600) + " h";
  return Math.floor(seconds / 86400) + " d";
}

const deliveryLabels = {
  delivered: "Accepted", cancelled: "Cancelled", blocked_decryption: "Blocked · encryption key",
  blocked_invalid: "Blocked · invalid event", blocked_receiver: "Blocked · receiver",
  retry_timeout: "Retry · timeout", retry_error: "Retry · error", retry_failed: "Retry · failed"
};

function showStream(data) {
  const states = {
    enabled: ["Enabled", "Registration is active. Check the last receipt separately to confirm delivery."],
    paused: ["Paused", "Existing pending events are on hold. Check the receiver credentials before resuming."],
    disabled: ["Disabled", "Review the stream configuration with the receiver before enabling delivery."],
    null: ["Not registered", "Use the discovery document to configure the receiver. Refresh after registration."]
  };
  const [label, help] = states[data.stream];
  const tone = data.stream === "enabled" ? "ok" : "warn";
  show("state", label, tone);
  show("registration", label, tone);
  show("stream-help", help);
  show("outcome", deliveryLabels[data.last_delivery] || "No attempts");
  show("attempted", date(data.last_delivery_at));
  show("accepted", date(data.last_accepted_at));
  show("pending", data.pending + " pending");
  show("blocked", String(data.blocked), data.blocked ? "warn" : "");
  show("oldest", data.oldest_pending_at === null ? "None" : age(data.observed_at - data.oldest_pending_at));
  const due = data.next_retry_at;
  show("retry", due !== null && due <= data.observed_at ? "Due now" : date(due, "None scheduled"));
  const used = data.pending + data.blocked;
  show("queue", used + " of " + data.capacity + " queue slots used. Blocked events require manual recovery.");
  const attention = byId("attention");
  attention.hidden = false;
  if (data.blocked || used >= data.capacity) {
    attention.href = "#recovery";
    attention.textContent = (used >= data.capacity ? "Queue full." : "Blocked deliveries.") + " Review recovery steps →";
  } else if (data.stream !== "enabled") {
    attention.href = "#setup";
    attention.textContent = data.stream ? "Delivery is inactive. Check the stream →" : "Get started with receiver setup →";
  } else {
    attention.hidden = true;
  }
}

function showDirectory(data) {
  const run = data.last_sync;
  const labels = {ok: "Complete", partial: "Partial", failed: "Failed"};
  const result = run ? labels[run.status] : "No runs";
  const enabled = data.scim_enabled;
  const stored = data.apple_grant_stored;
  const status = !enabled ? "Off" : !stored ? "Authorization needed" : result;
  show("sync", status, !enabled ? "" : stored && run?.status === "ok" ? "ok" : "warn");
  show("ran", date(data.last_sync_at));
  show("complete", date(data.last_complete_at));
  show("next", date(data.next_sync_at, "None scheduled"));
  let grant = "Configure Apple and Authentik credentials in the deployment to enable directory sync.";
  if (enabled) {
    grant = stored ? "Apple authorization is stored. Check the latest run to verify sync." : "No Apple authorization stored.";
    grant += byId("apple").querySelector("form") ?
      " Authorizing starts a sync and may change Apple accounts. Check the group scope first." :
      " Only an administrator can authorize Apple.";
  }
  show("grant", grant);
  show("result", run ? "Last run: " + result + " · " + run.created + " created · " + run.updated +
    " updated · " + run.skipped + " skipped · " + run.conflicts + " conflicts · " + run.errors + " errors" : "");
}

let staleTimer;
let loading = false;
async function load() {
  if (loading) return;
  loading = true;
  refresh.disabled = true;
  notice.hidden = true;
  clearTimeout(staleTimer);
  show("freshness", "Loading service data…");
  try {
    const response = await fetch(byId("overview").dataset.endpoint, {
      cache: "no-store", redirect: "error", signal: AbortSignal.timeout(10000)
    });
    if (response.status === 401 || response.status === 403) {
      snapshot.hidden = true;
      refresh.hidden = true;
      document.querySelector(".account form").hidden = true;
      byId("login").hidden = false;
      show("freshness", "Your session ended. Sign in to continue.");
      return;
    }
    if (!response.ok) throw new Error();
    const data = await response.json();
    showStream(data);
    showDirectory(data);
    const stamp = date(data.observed_at);
    show("freshness", "Updated " + stamp);
    staleTimer = setTimeout(() => show("freshness", "Out of date · Last updated " + stamp, "warn"), 60000);
    refresh.textContent = "Refresh";
    const first = snapshot.hidden;
    snapshot.hidden = false;
    if (first && location.hash) {
      const target = byId(location.hash.slice(1));
      if (target && snapshot.contains(target)) target.scrollIntoView();
    }
  } catch {
    show("freshness", snapshot.hidden ? "Service data unavailable" : "Previous snapshot · Out of date", "warn");
    notice.textContent = "Could not load current service data. Try again shortly.";
    notice.hidden = false;
    refresh.textContent = "Retry";
  } finally {
    refresh.disabled = false;
    loading = false;
  }
}
refresh.onclick = load;
window.addEventListener("pageshow", event => {
  if (event.persisted) location.reload();
});
load();
