"use strict";

const $ = selector => document.querySelector(selector);
const icons = {
  expand: "M9 3H3v6m12-6h6v6M3 15v6h6m6 0h6v-6",
  shrink: "M3 9h6V3m6 0v6h6M3 15h6v6m6 0v-6h6",
  refresh: "M20 11a8 8 0 1 0-2 6M20 4v7h-7",
  moon: "M21 13A9 9 0 0 1 11 3a9 9 0 1 0 10 10Z",
  sun: "M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0",
  sample: "M9 3h6m-5 0v7L4 19q-1 2 2 2h12q3 0 2-2l-6-9V3M8 14h8",
  upload: "M5 15v5h14v-5M12 16V3m-5 5 5-5 5 5",
  download: "M5 15v5h14v-5M12 3v12m-5-5 5 5 5-5",
  list: "M4 5h1m4 0h11M4 12h1m4 0h11M4 19h1m4 0h11",
  diff: "M4 7h8M8 3v8m4 6h8M4 20 20 4",
  code: "m7 6-6 6 6 6m10-12 6 6-6 6M14 3l-4 18",
  tree: "M3 3h6v6H3zM15 9h6v5h-6zM15 17h6v5h-6zM6 9v10h9m-9-8h9",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0m-2 5 6 6",
  play: "M6 4v16l14-8Z",
  clipboard: "M9 5H5v16h14V5h-4M9 3h6v4H9zM9 12h6m-6 4h4",
  copy: "M9 9h11v12H9zM15 6V3H4v12h2",
  lock: "M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3",
  shield: "M12 2 3 6v5q0 7 9 11 9-4 9-11V6ZM8 12l3 3 5-6",
};

function icon(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(svg.namespaceURI, "path");
  path.setAttribute("d", icons[name]);
  svg.append(path);
  return svg;
}

function element(tag, value, className = "") {
  const node = document.createElement(tag);
  node.className = className;
  node.textContent = value;
  return node;
}

document.querySelectorAll("[data-icon]").forEach(node => node.prepend(icon(node.dataset.icon)));

function theme(dark) {
  document.documentElement.classList.toggle("dark", dark);
  $('meta[name="theme-color"]').content = dark ? "#171a21" : "#ffffff";
  $("#theme").setAttribute("aria-pressed", dark);
  $("#theme").replaceChildren(icon(dark ? "sun" : "moon"));
}

try { theme(localStorage.getItem("theme") === "dark"); } catch { theme(false); }
$("#theme").onclick = () => {
  const dark = !document.documentElement.classList.contains("dark");
  theme(dark);
  try { localStorage.setItem("theme", dark ? "dark" : "light"); } catch { /* Private storage */ }
};

let state;
let active;
let selected = new Set();
let names = new Map();
let view = "diff";
let busy = false;
let files = {};
let previewTimer;
let controller;

async function api(route, payload, signal) {
  const options = { headers: { "X-Wire2MCP": "studio" }, signal, cache: "no-store" };
  if (payload !== undefined) {
    options.method = "POST";
    if (payload instanceof File) {
      options.body = payload;
    } else {
      options.headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(payload);
    }
  }
  const response = await fetch("/api/" + route, options);
  if (!response.ok) {
    const result = await response.json().catch(() => ({}));
    throw new Error(result.error || response.statusText);
  }
  return route === "download" ? response.blob() : response.json();
}

function message(value = "") {
  $("#message").hidden = !value;
  $("#message").textContent = value;
}

function panel(name) {
  $("main").dataset.panel = name;
  if (name === "inspect") expandPreview(false);
  for (const button of $("#workspace").children) {
    button.setAttribute("aria-pressed", button.dataset.panel === name);
  }
}
function expandPreview(expanded) {
  $("main").classList.toggle("expanded", expanded);
  const button = $("#expand");
  button.setAttribute("aria-pressed", expanded);
  button.title = expanded ? "Restore inspector" : "Expand preview";
  button.setAttribute("aria-label", button.title);
  button.replaceChildren(icon(expanded ? "shrink" : "expand"));
}
$("#expand").onclick = () => expandPreview(!$("main").classList.contains("expanded"));
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && !$("#curl").open) expandPreview(false);
});
for (const button of $("#workspace").children) button.onclick = () => panel(button.dataset.panel);

async function load(route, payload) {
  if (busy) return;
  busy = true;
  message(route === "analyze" ? "Analyzing endpoint…" : "Loading capture…");
  for (const node of [$("#demo"), $("#import"), $("#paste"), $("#license"), $("main"), $("#empty")]) node.inert = true;
  controller?.abort();
  clearTimeout(previewTimer);
  try {
    const next = await api(route, payload);
    const reset = !state || route === "demo" || route.startsWith("upload") ||
      (route === "state" && next.revision !== state.revision);
    if (route === "curl") {
      const remap = id => next.remap[id];
      selected = new Set([...Array.from(selected, remap).filter(Boolean), ...next.added]);
      const renamed = new Map(Array.from(names, ([id, name]) => [remap(id), name]));
      names = new Map(next.endpoints.map(item => [item.id, renamed.get(item.id) ?? item.tool_name]));
      active = next.endpoints.find(item => item.id === next.added.at(-1));
      $("#search").value = "";
      $("#diagnostics").open = false;
      view = "diff";
      panel("inspect");
      $("#curl").close();
    } else if (reset) {
      selected = new Set(next.endpoints.slice(0, 1).map(endpoint => endpoint.id));
      names = new Map(next.endpoints.map(endpoint => [endpoint.id, endpoint.tool_name]));
      $("#prefix").value = $("#search").value = "";
      $("#full").checked = next.pro;
      $("#diagnostics").open = false;
      $("#list").scrollTop = 0;
      view = "diff";
      panel("inspect");
    } else if (next.pro && !state.pro) {
      $("#full").checked = true;
    }
    state = next;
    active = (!reset && next.endpoints.find(item => item.id === active?.id)) || next.endpoints[0];
    $("#capture").textContent = next.name;
    $("#capture").title = next.name;
    $("#license").replaceChildren(icon("refresh"), next.pro ? "Pro" : "Community");
    $("#empty").hidden = Boolean(active);
    $("main").hidden = $("#workspace").hidden = !active;
    if (active) {
      renderList();
      if (route === "curl") $("#list [aria-current=true]")?.scrollIntoView({block: "nearest"});
      inspect();
    }
    message();
  } catch (error) {
    if (route === "curl" && $("#curl").open) {
      message();
      $("#curlError").textContent = error.message;
    } else {
      message(error.message);
    }
    if (!active) $("#empty").hidden = false;
  } finally {
    busy = false;
    $("#paste").disabled = !state;
    for (const node of [$("#demo"), $("#import"), $("#paste"), $("#license"), $("main"), $("#empty")]) node.inert = false;
    if (active) preview();
  }
}

const dialog = $("#curl");
const command = $("#command");
$("#paste").onclick = () => dialog.showModal();
function updateCommand() {
  $("#add").disabled = !command.value.trim();
  $("#curlError").textContent = "";
}
command.oninput = event => {
  const emptyBeforePaste = $("#add").disabled && !busy;
  updateCommand();
  if (emptyBeforePaste && event.inputType === "insertFromPaste" && /^\s*curl\s/.test(command.value)) {
    $("#add").click();
  }
};
$("#example").onclick = () => {
  command.value = [
    "curl 'https://api.example.com/v1/orders?region=eu' \\",
    "  -H 'Content-Type: application/json' \\",
    "  -H 'Authorization: Bearer example-token' \\",
    "  -H 'Accept-Language: en-US' \\",
    "  -b 'session=example-session' \\",
    "  --data-raw '{\"sku\":\"linen\",\"quantity\":2}'",
  ].join("\n");
  updateCommand();
  command.focus();
};
dialog.onclose = () => {
  command.value = "";
  updateCommand();
};
dialog.onsubmit = async event => {
  if (event.submitter?.value === "cancel") return;
  event.preventDefault();
  $("#add").disabled = true;
  await load("curl", {revision: state.revision, text: command.value});
  $("#add").disabled = !command.value.trim();
};
command.onkeydown = event => {
  if (event.key === "Enter" && (event.metaKey || event.ctrlKey)) {
    event.preventDefault();
    $("#add").click();
  }
};

$("#refresh").onclick = $("#license").onclick = () => load("state");
$("#choose").onclick = $("#import").onclick = () => $("#file").click();
$("#sample").onclick = $("#demo").onclick = () => load("demo", {});
function upload(file) {
  if (file) load("upload?name=" + encodeURIComponent(file.name), file);
}
$("#file").onchange = event => {
  upload(event.target.files[0]);
  event.target.value = "";
};
window.ondragover = event => {
  event.preventDefault();
  if (!busy && event.dataTransfer.types.includes("Files")) $("#drop").hidden = false;
};
window.ondragleave = event => {
  if (!event.relatedTarget) $("#drop").hidden = true;
};
window.ondrop = event => {
  event.preventDefault();
  $("#drop").hidden = true;
  upload(event.dataTransfer.files[0]);
};

function filtered() {
  const query = $("#search").value.trim().toLowerCase();
  return state.endpoints.filter(item => [item.method, item.path, item.protocol, item.operation,
    item.base_url, names.get(item.id)].join(" ").toLowerCase().includes(query));
}

function selection() {
  const visible = filtered();
  const checked = visible.filter(item => selected.has(item.id)).length;
  $("#all").disabled = !visible.length;
  $("#all").checked = checked > 0 && checked === visible.length;
  $("#all").indeterminate = checked > 0 && checked < visible.length;
  $("#selection").textContent = selected.size + " selected for export";
  $("#included").textContent = selected.size + " selected";
  $("#excluded").hidden = selected.has(active.id);
}

function protocol(item) {
  return ({
    empty: "No body", json: "JSON", graphql: "GraphQL", protobuf: "Protobuf", sse: "SSE",
    grpc: "gRPC", "grpc-web": "gRPC-Web", "grpc-web-text": "gRPC-Web-Text",
  })[item.protocol] || item.protocol;
}

const groups = {
  protocol,
  method: item => item.method,
  samples: item => item.samples + (item.samples === 1 ? " sample" : " samples"),
  auth: item => item.auth ? "Credentials detected" : "No credentials detected",
  tls: item => item.ablation.ran_live ? item.ablation.tls.recommended_engine : "Untested",
};

function renderList() {
  const visible = filtered();
  $("#count").textContent = visible.length;
  const list = $("#list");
  list.replaceChildren();
  if (!visible.length) list.append(element("p", "No matching endpoints"));
  const groupBy = groups[$("#group").value];
  const grouped = new Map();
  for (const item of visible) {
    const key = groupBy ? groupBy(item) : "";
    if (!grouped.has(key)) grouped.set(key, []);
    grouped.get(key).push(item);
  }
  for (const [name, items] of grouped) {
    if (name) list.append(element("h3", name, "group"));
    for (const item of items) list.append(endpointRow(item));
  }
  selection();
}

function endpointRow(item) {
  const row = element("div", "", "endpoint");
  const box = document.createElement("input");
  box.type = "checkbox";
  box.checked = selected.has(item.id);
  box.setAttribute("aria-label", ["Export", item.method, item.path, item.operation, protocol(item)].filter(Boolean).join(" "));
  box.onchange = () => {
    if (box.checked) selected.add(item.id);
    else selected.delete(item.id);
    selection();
    preview();
  };
  const button = document.createElement("button");
  button.title = [item.base_url, item.path, item.operation].filter(Boolean).join(" ");
  button.setAttribute("aria-current", item.id === active.id);
  const method = element("b", item.method, "method");
  method.dataset.method = item.method;
  const title = element("span", "", "line");
  const label = element("span", "", "endpoint-name");
  for (const part of (item.operation || item.path).split(/(?<=\/|\.)/)) {
    label.append(part, document.createElement("wbr"));
  }
  title.append(method, label);
  const info = element("span", "", "line info");
  info.append(element("span", protocol(item), "protocol"), samples(item));
  if (item.auth) {
    const auth = element("span", "Auth");
    auth.prepend(icon("lock"));
    info.append(auth);
  }
  if (item.ablation.tls.requires_browser_tls) info.append(element("span", "TLS", "warn"));
  button.append(title, info);
  button.onclick = () => {
    list.querySelector('[aria-current="true"]')?.setAttribute("aria-current", "false");
    button.setAttribute("aria-current", "true");
    active = item;
    panel("inspect");
    inspect();
  };
  row.append(box, button);
  return row;
}
function samples(item) {
  return element("span", groups.samples(item));
}
$("#group").onchange = renderList;
$("#search").oninput = renderList;
$("#all").onchange = event => {
  for (const item of filtered()) {
    if (event.target.checked) selected.add(item.id);
    else selected.delete(item.id);
  }
  renderList();
  preview();
};

function inspect() {
  $("#inspect").scrollTop = 0;
  $("#method").textContent = active.method;
  $("#method").dataset.method = active.method;
  $("#path").textContent = active.path;
  $("#tool").value = names.get(active.id);
  $("#excluded").hidden = selected.has(active.id);
  $("#meta").replaceChildren(
    element("span", active.status || "Request only", !active.status ? "" : active.status >= 400 ? "bad" : "ok"),
    element("span", protocol(active), "protocol"), samples(active),
    element("span", active.operation), element("span", active.base_url)
  );
  const result = active.ablation;
  const verified = result.ran_live && result.replay_verified;
  const dropped = result.dropped_atoms.length;
  const total = result.total_candidates + active.rows.filter(row => row.location === "body").length;
  $("#reduction").textContent = total ? Math.round(100 * dropped / total) + "% noise removed" : "No candidates";
  $("#removed").textContent = total ? total + " → " + (total - dropped) + " fields" : "";
  $("#noise").max = total || 1;
  $("#noise").value = dropped;
  $("#verification").textContent = verified ? "Verified" : result.ran_live ? "Unverified" : "Offline";
  $("#verification").classList.toggle("verified", verified);
  $("#probes").textContent = result.probe_count + " probes";
  const locked = active.mutating && !state.allow_mutations;
  $("#live").disabled = !state.live || locked;
  $("#lock").textContent = locked ? "Write lock · Start with --allow-mutations to replay writes." :
    !state.live ? "Offline · Start with --base-url to enable replay." : "Replay target · " + state.base_url;
  const {tls, signature} = result;
  $("#tls").textContent = "TLS / JA3 · " + (result.ran_live ? tls.recommended_engine : "Untested");
  $("#tls").className = tls.requires_browser_tls ? "warn" : "";
  $("#signature").textContent = "Anti-replay · " + (signature.is_dynamic_signature ? "Dynamic signature" : result.ran_live ? "No signal" : "Untested");
  $("#signature").className = signature.is_dynamic_signature ? "warn" : "";
  $("#reasons").replaceChildren(...[tls.reason, signature.reason, ...result.notes].filter(Boolean).map(note => element("p", note)));
  $("#noRows").hidden = Boolean(active.rows.length);
  const kept = new Set(result.kept_atoms);
  // The report may retain fields absent from the representative replay.
  const hasUntested = result.notes.some(note => note.includes("header/cookie atoms not present"));
  const rows = [...active.rows].sort((a, b) => Number(a.dropped) - Number(b.dropped));
  $("#rows").replaceChildren(...rows.map(row => {
    const tested = verified && (!hasUntested || row.location === "query");
    const required = tested && (kept.has(row.name) || (row.location === "header" && kept.has(row.name.toLowerCase())));
    const tr = element("tr", "", row.dropped ? "dropped" : row.env ? "secret" : required ? "required" : "kept");
    const key = element("th", "");
    key.scope = "row";
    key.append(element("span", row.name), element("small", row.location));
    const value = element("td", row.value);
    const decision = element("td", row.dropped ? "DROPPED NOISE" : row.env ? "SECRET → ENV VAR" : required ? "REQUIRED" : "KEPT");
    if (row.env && !row.dropped) decision.append(element("code", row.env));
    tr.append(key, value, decision);
    return tr;
  }));
  showView(view);
}

function wireTree(fields) {
  const tree = element("ul", "", "wire");
  const types = {0: "varint", 1: "fixed64", 2: "length-delimited", 5: "fixed32"};
  for (const field of fields) {
    const row = document.createElement("li");
    const label = element(field.children ? "summary" : "div", "", "wire-field");
    label.append(element("b", "field_" + field.field_number),
      element("span", "wire_type " + field.wire_type + " · " + (types[field.wire_type] || "unknown")));
    if (field.children) {
      const details = document.createElement("details");
      details.open = true;
      details.append(label, wireTree(field.children));
      row.append(details);
    } else {
      label.append(element("code", String(field.value)));
      row.append(label);
    }
    tree.append(row);
  }
  return tree;
}

function showView(name) {
  view = name;
  for (const button of $("#tabs").children) button.setAttribute("aria-pressed", button.dataset.view === view);
  $("#diff").hidden = view !== "diff";
  $("#data").hidden = view === "diff";
  $("#data").replaceChildren();
  if (view === "diff") return;
  for (const key of ["request", "response"]) {
    const payload = active[view][key];
    if (payload == null) continue;
    const heading = key === "request" ? "Request" : "Response";
    $("#data").append(element("h3", heading + (view === "schema" ? " schema" : "")));
    if (view === "decoded" && active.protocol === "protobuf" &&
        Array.isArray(payload) && payload.every(field => field?.field_number != null)) {
      $("#data").append(wireTree(payload));
      continue;
    }
    const code = element("pre", JSON.stringify(payload, null, 2));
    code.tabIndex = 0;
    $("#data").append(code);
  }
  if (!$("#data").children.length) $("#data").append(element("p", "No structured body in this sample."));
}
for (const button of $("#tabs").children) button.onclick = () => showView(button.dataset.view);
function analyze(live) {
  load("analyze", { revision: state.revision, id: active.id, live });
}
$("#offline").onclick = () => analyze(false);
$("#live").onclick = () => analyze(true);

function exportOptions() {
  const ids = Array.from(selected);
  return {
    revision: state.revision, ids,
    names: Object.fromEntries(ids.map(id => [id, names.get(id)])),
    prefix: $("#prefix").value, lang: $("#lang").value, full_spec: $("#full").checked,
  };
}

function renderCode() {
  const code = $("#code");
  const source = files[$("#files").value];
  code.replaceChildren();
  code.scrollTop = code.scrollLeft = 0;
  if (source.length > 150000) {
    code.textContent = source;
    return;
  }
  const tokens = /(#.*|\/\/.*)|("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')|\b(import|from|as|def|return|class|const|async|function|export|if|else|await|try|except|raise|true|false|null|None|True|False)\b/g;
  for (const line of source.split("\n")) {
    const row = element("span", "", "source");
    let start = 0;
    for (const match of line.matchAll(tokens)) {
      row.append(line.slice(start, match.index), element("span", match[0],
        match[1] ? "comment" : match[2] ? "string" : "keyword"));
      start = match.index + match[0].length;
    }
    row.append(line.slice(start));
    code.append(row);
  }
}

let preferredFile = "client.py";
function preview() {
  clearTimeout(previewTimer);
  controller?.abort();
  $("#health").replaceChildren();
  $("#checks").replaceChildren();
  $("#doctor").disabled = true;
  const options = exportOptions();
  const gated = !state.pro && (selected.size > 2 || options.full_spec);
  $("#spec").textContent = options.full_spec ? "All selected" : "First endpoint";
  $("#gate").hidden = !gated;
  $("#editor").hidden = gated;
  $("#download").disabled = $("#copy").disabled = $("#files").disabled = true;
  $("#files").replaceChildren();
  $("#leaks").className = "";
  $("#leaks").textContent = "Leak Gate pending";
  $("#code").textContent = "";
  files = {};
  if (gated) return;
  if (!selected.size) {
    $("#code").textContent = "Select an endpoint to preview files.";
    return;
  }
  const tools = Object.values(options.names);
  if (tools.some(name => !name || !/^[\w.-]{1,128}$/.test(options.prefix + name))) {
    $("#code").textContent = "Use 1–128 letters, digits, underscores, dots or hyphens including the prefix.";
    return;
  }
  if (new Set(tools).size !== tools.length) {
    $("#code").textContent = "Each tool needs a unique name.";
    return;
  }
  $("#code").textContent = "Generating files…";
  controller = new AbortController();
  const {signal} = controller;
  previewTimer = setTimeout(async () => {
    try {
      const result = await api("preview", options, signal);
      if (signal.aborted) return;
      files = result.files;
      const paths = Object.keys(files);
      $("#files").replaceChildren(...paths.map(path => new Option(path, path)));
      if (paths.includes(preferredFile)) $("#files").value = preferredFile;
      renderCode();
      $("#copy").disabled = $("#files").disabled = false;
      const passed = result.leaks === 0;
      $("#leaks").replaceChildren(icon("shield"), passed ? "Secret Leak Gate · 0 leaks" : "Secret Leak Gate failed");
      $("#leaks").className = passed ? "ok" : "bad";
      $("#doctor").disabled = $("#download").disabled = !passed;
    } catch (error) {
      if (!signal.aborted) {
        $("#code").textContent = error.message;
        $("#leaks").textContent = "Preview failed";
      }
    }
  }, 220);
}
$("#files").onchange = event => {
  preferredFile = event.target.value;
  renderCode();
};
$("#tool").oninput = event => {
  names.set(active.id, event.target.value);
  preview();
};
$("#prefix").oninput = $("#full").onchange = preview;
$("#lang").onchange = event => {
  preferredFile = event.target.value === "ts" ? "client.ts" : "client.py";
  preview();
};
$("#copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText(files[$("#files").value]);
    $("#copy").replaceChildren("Copied");
    setTimeout(() => $("#copy").replaceChildren(icon("copy")), 1300);
  } catch {
    message("Clipboard unavailable. Select the code and copy it manually.");
  }
};
$("#doctor").onclick = async () => {
  const {signal} = controller;
  const health = $("#health");
  const checks = $("#checks");
  $("#doctor").disabled = true;
  checks.replaceChildren();
  health.className = "";
  health.textContent = "Checking…";
  try {
    const result = await api("doctor", exportOptions(), signal);
    if (signal.aborted) return;
    const skipped = result.checks.some(check => check.status === "skip");
    health.className = !result.passed ? "bad" : skipped ? "warn" : "ok";
    health.textContent = !result.passed ? "Failed" : skipped ? "Partial" : "Passed";
    for (const {target, status, detail} of result.checks) {
      const row = element("div", "", "line");
      row.append(element("span", target), element("span", detail,
        status === "fail" ? "bad" : status === "skip" ? "warn" : ""));
      checks.append(row);
    }
  } catch (error) {
    if (!signal.aborted) {
      health.className = "bad";
      health.textContent = "Failed";
      checks.textContent = error.message;
    }
  } finally {
    if (!signal.aborted) $("#doctor").disabled = false;
  }
};
$("#download").onclick = async () => {
  const options = exportOptions();
  const current = controller;
  $("#download").disabled = true;
  message();
  try {
    const blob = await api("download", options, current.signal);
    if (current.signal.aborted) return;
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "wire2mcp.zip";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 30000);
  } catch (error) {
    if (!current.signal.aborted) message(error.message);
  } finally {
    if (!current.signal.aborted) $("#download").disabled = false;
  }
};

load("state");
