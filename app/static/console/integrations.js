const pages = ["stream", "hook", "directory", "access", "overview"];
const sections = ["receiver", "webhook", "oidc"];
let step = -1;
let connections;
let operating = false;
const unsaved = new Set();
const formFor = key => el(key + "-form");
const showResult = (key, message, fail = false) => {
  text(key + "-result", message);
  el(key + "-result").className = fail ? "error" : "good";
};
function guideControls() {
  if (step < 0 || !connections) return;
  const blocked = step === 0 && !connections.receiver.status;
  const changed = unsaved.size || dirty();
  const tips = ["Register a receiver to continue.", "Check that Authentik can reach this URL.",
    "Directory sync is optional.", "Keep the current login or test a change.", "Review service status before leaving setup."];
  let tip = tips[step];
  if (step === 0 && !blocked) tip = "Receiver registered.";
  if (changed) tip = "Save or discard your changes first.";
  text("step-help", tip);
  el("continue").disabled = !!(operating || saving || blocked || changed);
  el("previous").disabled = !!(!step || operating || saving || changed);
}
function guide(index) {
  step = index;
  const active = step >= 0;
  document.querySelector(".tabs").hidden = active;
  el("guide").hidden = el("guide-nav").hidden = !active;
  text("setup-label", active ? "Exit guide" : "Setup guide");
  if (!active) {
    const current = tabs.find(tab => tab.getAttribute("aria-selected") === "true");
    if (current) current.click();
    return;
  }
  selectTab(pages[step]);
  text("title", ["Connect a receiver", "Receive events", "Sync users", "Check sign-in", "Review setup"][step]);
  text("subtitle", [
    "Enter the receiver details and verify delivery.",
    "Configure authentication and check event intake.",
    "Choose whether to synchronize accounts with Apple.",
    "Check the identity provider and access groups.",
    "Confirm service status before finishing."
  ][step]);
  const items = document.querySelectorAll(".step-item");
  items.forEach((item, i) => {
    item.classList.toggle("active", i === step);
    item.classList.toggle("done", i < step);
    if (i === step) item.setAttribute("aria-current", "step");
    else item.removeAttribute("aria-current");
  });
  el("previous").disabled = !step;
  let next = "Continue";
  if (step === 4) next = "Finish";
  else if (step === 2 && !snapshot.apple_grant_stored) next = "Skip for now";
  text("continue", next);
  guideControls();
  if (!el("snapshot").hidden) {
    workspace.focus({preventScroll:true});
    workspace.scrollIntoView({block:"start"});
  }
}
el("setup").onclick = () => guide(step < 0 ? 0 : -1);
el("previous").onclick = () => guide(step - 1);
el("continue").onclick = () => guide(step === 4 ? -1 : step + 1);
function updateControls() {
  if (!connections || expired) return;
  for (const key of sections) {
    const form = formFor(key);
    form.querySelector("fieldset").disabled = operating;
    form.querySelector("[data-discard]").hidden = !unsaved.has(key);
    for (const button of form.querySelectorAll("button")) button.disabled = operating;
  }
  const changed = unsaved.has("receiver");
  for (const id of ["verify","toggle-stream","remove-stream"]) el(id).disabled = operating || changed;
  el("save-receiver").disabled = operating || (!changed && !!connections.receiver.status);
  const h = connections.webhook;
  const bearer = el("auth-mode").value === "bearer";
  const replace = el("auth-mode").value !== h.mode;
  el("credential").required = replace;
  text("credential-name", bearer ? "Bearer token" : "Signing secret");
  text("credential-hint", replace ? "Enter a new credential of at least 32 characters." :
    "Leave blank to keep the current credential. Use at least 32 characters to rotate.");
  text("auth-hint", bearer ? "Send Authorization: Bearer <token>." : "Send X-Authentik-Signature: sha256=<digest> over the raw body.");
  el("test-hook").disabled = operating || unsaved.has("webhook") || !h.enabled || h.mode === "unsigned";
  el("listen").disabled = el("test-hook").disabled;
  formFor("webhook").querySelector(".primary").disabled = operating || !unsaved.has("webhook");
  el("client-secret").required = el("provider").value !== connections.oidc.issuer || el("client-id").value !== connections.oidc.client_id;
  el("token").required = !!connections.receiver.status && !!el("endpoint").value;
  guideControls();
}
function renderReceiver(data) {
  const existing = !!data.status;
  el("endpoint").value = el("token").value = "";
  el("endpoint").required = !existing;
  el("audience").value = data.audience;
  el("endpoint").placeholder = existing ? "Keep current endpoint" : "https://receiver.example.org/events";
  text("endpoint-hint", existing ? "Current host · " + data.host + ". Enter a full URL only to replace it." : "HTTPS push URL supplied by the receiver.");
  text("token-hint", existing ? "Leave blank to keep the token. Enter a new token when replacing the URL." : "Enter the token without the Bearer prefix if required.");
  el("events").replaceChildren();
  const names = {"credential-change":"Credential change","session-revoked":"Session revoked",verification:"Verification"};
  for (const uri of data.supported) {
    const row = document.createElement("label");
    row.className = "check";
    const box = document.createElement("input");
    box.type = "checkbox";
    box.value = uri;
    box.checked = data.events.includes(uri);
    row.append(box, names[uri.split("/").pop()] || uri);
    el("events").append(row);
  }
  badge(el("receiver-state"), {enabled:"Enabled",paused:"Paused",disabled:"Disabled"}[data.status] || "Not registered",
    data.status === "enabled" ? "good" : "");
  text("receiver-info", existing ? "Send a signed verification SET to " + data.host + " without changing the stream." :
    "Registration sends a signed verification SET. The receiver must return an empty HTTP 202.");
  text("save-receiver", existing ? "Verify and save" : "Verify and register");
  el("stream-tools").hidden = el("remove-stream").hidden = !existing;
  text("toggle-stream", data.status === "enabled" ? "Pause" : "Resume");
  text("transmitter", el("issuer").textContent);
  el("open-discovery").href = el("discovery").href;
}

function renderWebhook(data) {
  el("auth-mode").value = data.mode === "unsigned" ? "bearer" : data.mode;
  el("credential").value = "";
  el("intake").checked = data.enabled;
  text("hook-url", data.url);
  text("last-inbound", date(data.received, "Nothing received yet"));
  let status = "Enabled";
  if (!data.enabled) status = "Paused";
  else if (data.mode === "unsigned") status = "Unsigned";
  for (const id of ["intake-state","hook-state"]) badge(el(id),status,status === "Enabled" ? "good" : "warn");
  text("hook-help", data.mode.toUpperCase() + " · " + (data.received ? "Last request " + date(data.received) : "No requests since start or edit"));
}

function renderOIDC(data) {
  el("provider").value = data.issuer;
  el("client-id").value = data.client_id;
  el("client-secret").value = "";
  el("admins").value = data.admin_group;
  el("viewers").value = data.viewer_group || "";
  text("callback", data.callback);
}

function renderForm(key, data) {
  unsaved.delete(key);
  connections[key] = data;
  const renderers = {receiver:renderReceiver,webhook:renderWebhook,oidc:renderOIDC};
  renderers[key](data);
}
async function loadConnections(first) {
  if (!admin || expired) return;
  const data = await request("connections");
  if (expired || review.open) return;
  if (!connections) connections = {};
  for (const key of sections) {
    if (!unsaved.has(key)) {
      if (connections[key]?.revision !== data[key].revision) {
        showResult(key, "");
        if (key === "webhook") stopListening();
      }
      renderForm(key, data[key]);
    }
  }
  el("open-stream").hidden = el("hook-overview").hidden = el("setup").hidden = false;
  el("discovery").hidden = true;
  updateControls();
  if (first && !location.hash && !data.receiver.status && !el("overview").hidden) guide(0);
}
async function operationSucceeded(key, payload, endpoint, result, message) {
  if (expired) return;
  unsaved.delete(key);
  if (key === "oidc" && result.url) {
    el("client-secret").value = "";
    location.assign(result.url);
    return;
  }
  formFor(key).querySelector('input[type="password"]').value = "";
  if (payload.action !== "verify" && endpoint !== "probe") {
    if (!dirty()) invalidateSettings();
    await loadConnections(false);
    await refresh();
  }
  showResult(key, message);
  el(key + "-result").scrollIntoView({block:"nearest"});
}

function operationError(key, status) {
  const invalid = {
    receiver:"Check the audience, events, allowed HTTPS host and token.",
    oidc:"Check the trusted issuer, client settings and distinct group names.",
    webhook:"Check the mode and credential."
  };
  const errors = {
    409:"Configuration or queue changed. Discard edits and refresh.",
    422:invalid[key],
    502:key === "receiver" ? "Receiver did not confirm delivery. Check its URL, token and HTTP response." : "Could not verify the identity provider.",
    429:"Too many requests. Wait a minute before retrying."
  };
  return errors[status] || "Could not confirm the result. Refresh to check.";
}

async function operate(key, payload, message, endpoint = key, revision = connections[key].revision) {
  if (operating || expired) return;
  operating = true;
  if (key === "webhook" && endpoint !== "probe") stopListening();
  showResult(key, "Checking…");
  updateControls();
  try {
    const result = await request(endpoint, {...payload,revision});
    await operationSucceeded(key, payload, endpoint, result, message);
  } catch (error) {
    showResult(key, operationError(key, error.status), true);
    el(key + "-result").scrollIntoView({block:"nearest"});
  } finally {
    operating = false;
    updateControls();
  }
}
for (const key of sections) {
  const form = formFor(key);
  form.oninput = form.onchange = () => {
    if (key === "webhook") stopListening();
    unsaved.add(key);
    showResult(key, "");
    updateControls();
  };
  form.querySelector("[data-discard]").onclick = () => {
    renderForm(key, connections[key]);
    updateControls();
    showResult(key, "");
  };
}
function receiverAction(action, values = {}) {
  const {pending,host,revision} = connections.receiver;
  const actionName = {register:"Register",edit:"Save changes",pause:"Pause",resume:"Resume",delete:"Delete"}[action];
  const warnings = {pause:"Pending events stay queued.",resume:"Verification runs before delivery resumes.",
    register:"A signed verification SET will be sent.",edit:"Changes apply only after the receiver accepts a verification SET.",
    delete:"This permanently removes the stream."};
  const risk = pending && ["edit","delete","register"].includes(action);
  const lines = [values.endpoint ? new URL(values.endpoint).hostname : host];
  if (values.events) lines.push(values.events.length + " event types selected");
  const messages = {delete:"Stream deleted.",pause:"Stream paused."};
  confirmAction(actionName + "?", lines, warnings[action] + (risk ? " This may discard " + pending + " pending deliveries." : ""),
    actionName, () => operate("receiver", {action,...values,pending,confirm:true},
      messages[action] || "Receiver verified · HTTP 202. Changes saved.", "receiver", revision));
}
formFor("receiver").onsubmit = event => {
  event.preventDefault();
  const events = Array.from(el("events").querySelectorAll("input")).filter(box => box.checked).map(box => box.value);
  if (!events.length) return showResult("receiver", "Select at least one event.", true);
  if (el("endpoint").value && !URL.canParse(el("endpoint").value)) return showResult("receiver","Enter a valid HTTPS URL.",true);
  receiverAction(connections.receiver.status ? "edit" : "register", {audience:el("audience").value.trim(),
    endpoint:el("endpoint").value || null,token:el("token").value || null,events});
};
el("verify").onclick = () => operate("receiver", {action:"verify"}, "Test SET accepted · HTTP 202.");
el("toggle-stream").onclick = () => receiverAction(connections.receiver.status === "enabled" ? "pause" : "resume");
el("remove-stream").onclick = () => receiverAction("delete");
formFor("webhook").onsubmit = event => {
  event.preventDefault();
  const revision = connections.webhook.revision;
  const payload = {enabled:el("intake").checked,mode:el("auth-mode").value,credential:el("credential").value || null};
  confirmAction("Update Authentik webhook?", [payload.enabled ? "Receive events" : "Pause intake",payload.mode.toUpperCase()],
    payload.credential ? "Update the sender with the new credential. The old one stops working immediately." : "The change takes effect immediately.",
    "Save webhook", () => operate("webhook", payload, "Webhook saved.", "webhook", revision));
};
el("test-hook").onclick = () => operate("webhook", {}, "Local authentication and mapping passed.", "probe");
formFor("oidc").onsubmit = event => {
  event.preventDefault();
  if (dirty() || [...unsaved].some(key => key !== "oidc")) return showResult("oidc", "Save or discard edits on other tabs first.", true);
  const revision = connections.oidc.revision;
  const payload = {issuer:el("provider").value,client_id:el("client-id").value.trim(),client_secret:el("client-secret").value || null,
    admin_group:el("admins").value.trim(),viewer_group:el("viewers").value.trim() || null};
  confirmAction("Test administrator login?", [payload.issuer,"Admin group · " + payload.admin_group],
    "A successful admin login applies these settings and ends all console sessions. Sign in again to continue.",
    "Continue to sign-in", () => operate("oidc", payload, "Administrator login verified.", "oidc", revision));
};
for (const [id, source, key] of [["copy-hook","hook-url","webhook"],["copy-callback","callback","oidc"]]) {
  el(id).onclick = async () => {
    try {
      await navigator.clipboard.writeText(el(source).textContent);
      showResult(key, "Copied.");
    } catch { showResult(key, "Select and copy the address above.", true); }
  };
}

let listener;
function stopListening(message = "") {
  clearTimeout(listener?.timer);
  listener = undefined;
  text("listen", "Listen for 60 seconds");
  text("arrival", message);
}
el("listen").onclick = async () => {
  if (listener) return stopListening();
  const attempt = {until:Date.now() + 60000};
  listener = attempt;
  text("listen", "Stop listening");
  text("arrival", "Checking current intake…");
  const check = async () => {
    try {
      const current = (await request("connections")).webhook;
      if (listener !== attempt || expired) return;
      if (current.revision !== connections.webhook.revision) return stopListening("Settings changed. Refresh first.");
      if (Object.hasOwn(attempt, "initial") && current.sequence !== attempt.initial) {
        text("last-inbound", date(current.received));
        text("hook-help", current.mode.toUpperCase() + " · Last request " + date(current.received));
        return stopListening("Received an authenticated request.");
      }
      attempt.initial = current.sequence;
      const left = Math.ceil((attempt.until - Date.now()) / 1000);
      if (left <= 0) return stopListening("No new request. Check the URL and sender credentials.");
      text("arrival", "Waiting for Authentik · " + left + " s");
      attempt.timer = setTimeout(check, 4000);
    } catch {
      if (listener === attempt) stopListening("Could not check intake. Refresh and retry.");
    }
  };
  await check();
};
