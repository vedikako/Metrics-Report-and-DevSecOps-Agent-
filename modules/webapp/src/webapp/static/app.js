"use strict";
// Plain JS. Untrusted text is set with textContent; only server-rendered,
// HTML-escaped Markdown is assigned with innerHTML.

const $ = (id) => document.getElementById(id);

async function api(method, url, form) {
  const opts = { method, headers: { "X-Webapp": "1" } };
  if (form) opts.body = form;
  const r = await fetch(url, opts);
  let data;
  try { data = await r.json(); } catch (_) { data = { ok: false, error: `HTTP ${r.status}` }; }
  if (!r.ok && data.ok !== false) data.ok = false;
  return data;
}

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}

function banner(container, text, kind) {
  container.appendChild(el("div", text, "banner " + kind));
}

function msg(node, text, kind) {
  node.textContent = text || "";
  node.className = "msg " + (kind || "");
}

// ------------------------------------------------------------------ status

async function loadStatus() {
  const s = await api("GET", "/api/status");
  if (!s.ok) { $("st-provider").textContent = s.error || "error"; return; }
  $("st-provider").textContent = s.provider || "?";
  $("st-model").textContent = s.provider === "mock" ? "(mock: no model)" : (s.model || "?");
  $("st-endpoint").textContent =
    s.endpoint_answers === null ? "not checked (mock)" : (s.endpoint_answers ? "yes" : "no");
  $("st-metricsctl").textContent = s.metricsctl_found ? "found" : "not found";
  const notes = [];
  if (!s.config_file) notes.push("config/llm.json is absent; defaults are in use.");
  if (s.env_override) notes.push("Provider is set by an environment variable.");
  $("st-note").textContent = notes.join(" ");
  renderSetup(s);
}

function initStatus() {
  loadStatus();
  $("llm-test").addEventListener("click", async () => {
    const out = $("llm-test-out");
    out.textContent = "calling…";
    const r = await api("POST", "/api/llm/test");
    out.textContent = r.ok
      ? `ok in ${r.latency_ms} ms${r.mock ? " (mock provider, no network)" : ""}`
      : `failed: ${r.error || "no answer"}`;
  });
}

// ------------------------------------------------------------------ guide

// Fills the "Is it ready?" list, which only the Guide page has.
function renderSetup(s) {
  const list = $("setup-checks");
  if (!list) return;
  const row = (ok, label, text) => {
    const li = document.createElement("li");
    li.append(el("span", label, "pill " + (ok ? "done" : "v-UNKNOWN")), el("span", " " + text));
    return li;
  };
  const tool = s.metricsctl_found
    ? row(true, "Ready", "metricsctl was found, so the Metrics page works.")
    : row(false, "Missing", "metricsctl was not found. Build it as the README describes, then restart the app. The Secagent page works without it.");
  let model;
  if (s.provider === "mock") {
    model = row(true, "Offline", "The mock provider is set, so no real model is used. The demos need nothing more.");
  } else if (!s.config_file) {
    model = row(false, "Optional", "No model settings file yet. The demos work without one.");
  } else {
    model = row(true, "Set", `The model is ${s.model || "not named"}. Press Test LLM in the Status box to check that it answers.`);
  }
  list.replaceChildren(tool, model);
}

// Help panels start open and stay closed once the user closes them.
function initHelp() {
  for (const d of document.querySelectorAll("details[data-help]")) {
    const key = "help-closed-" + d.dataset.help;
    let closed = false;
    try { closed = localStorage.getItem(key) === "1"; } catch (_) { /* storage is off */ }
    d.open = !closed;
    d.addEventListener("toggle", () => {
      try { localStorage.setItem(key, d.open ? "0" : "1"); } catch (_) { /* storage is off */ }
    });
  }
}

// ------------------------------------------------------------------ metrics

function fmtScore(v) {
  return typeof v === "number" ? (Math.abs(v) >= 100 ? v.toFixed(1) : v.toFixed(4)) : String(v ?? "");
}

async function loadSessions(select) {
  const r = await api("GET", "/api/sessions");
  const body = $("sessions");
  body.replaceChildren();
  for (const s of r.sessions || []) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    const a = el("a", s.name);
    a.href = "#" + encodeURIComponent(s.name);
    a.addEventListener("click", (ev) => { ev.preventDefault(); showSession(s.name); });
    td.appendChild(a);
    tr.append(td, el("td", s.source), el("td", s.input_file), el("td", s.rows), el("td", s.anomalies));
    body.appendChild(tr);
  }
  if (!body.children.length) {
    const tr = document.createElement("tr");
    const td = el("td", "No sessions yet. Press Run demo replay to make one.", "hint"); td.colSpan = 5; tr.appendChild(td);
    body.appendChild(tr);
  }
  if (select) showSession(select);
}

async function showSession(name) {
  const r = await api("GET", "/api/sessions/" + encodeURIComponent(name));
  if (!r.ok) return;
  $("session-view").hidden = false;
  $("sv-name").textContent = r.name;
  const base = "/files/sessions/" + encodeURIComponent(r.name) + "/";
  $("sv-md").href = base + "report.md";
  $("sv-json").href = base + "anomalies.json";
  const b = $("sv-banner"); b.replaceChildren();
  if (r.explanations === "mock") banner(b, "Explanations in this session came from the mock provider (fixture text), not an LLM.", "info");
  $("sv-count").textContent = r.anomalies.length;
  const body = $("anomalies"); body.replaceChildren();
  for (const a of r.anomalies) {
    const tr = document.createElement("tr");
    const ev = Object.entries(a.evidence || {})
      .map(([k, v]) => `${k}=${typeof v === "number" ? +v.toPrecision(6) : v}`).join("  ");
    const metric = a.scope === "process" && a.pid != null ? `${a.metric} (pid ${a.pid})` : a.metric;
    tr.append(el("td", a.id), el("td", a.method), el("td", metric), el("td", fmtScore(a.score)), el("td", ev, "mono"));
    body.appendChild(tr);
  }
  $("report-frame").src = r.has_report ? base + "report.html" : "about:blank";
  $("sv-analyze").onclick = async () => {
    const f = new FormData(); f.append("explanations", $("explanations").value);
    msg($("run-msg"), "re-running analysis…");
    const x = await api("POST", "/api/sessions/" + encodeURIComponent(r.name) + "/analyze", f);
    msg($("run-msg"), x.ok ? "analysis written" : x.error, x.ok ? "ok" : "err");
    if (x.ok) showSession(r.name);
  };
  $("session-view").scrollIntoView({ behavior: "smooth", block: "start" });
}

function initMetrics() {
  loadSessions();
  $("demo-run").addEventListener("click", async () => {
    const f = new FormData(); f.append("explanations", $("explanations").value);
    msg($("run-msg"), "running demo replay…");
    $("demo-run").disabled = true;
    const r = await api("POST", "/api/metrics/demo", f);
    $("demo-run").disabled = false;
    msg($("run-msg"), r.ok ? "wrote sessions/" + r.session : r.error, r.ok ? "ok" : "err");
    if (r.ok) loadSessions(r.session);
  });
  $("upload-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(ev.target); f.append("explanations", $("explanations").value);
    msg($("run-msg"), "uploading and replaying…");
    const r = await api("POST", "/api/metrics/upload", f);
    msg($("run-msg"), r.ok ? "wrote sessions/" + r.session : r.error, r.ok ? "ok" : "err");
    if (r.ok) loadSessions(r.session);
  });
  if ($("live-panel")) initLive();
}

function initLive() {
  const out = $("live-out");
  const setRunning = (on) => { $("live-start").disabled = on; $("live-stop").disabled = !on; };
  const showOut = (lines) => { out.hidden = !lines || !lines.length; out.textContent = (lines || []).join("\n"); };
  api("GET", "/api/live").then((r) => { setRunning(!!r.running); showOut(r.output); });
  $("live-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(ev.target); f.append("explanations", $("explanations").value);
    msg($("live-msg"), "starting…");
    const r = await api("POST", "/api/live/start", f);
    msg($("live-msg"), r.ok ? "capturing; press Stop to write the session" : (r.message || r.error), r.ok ? "ok" : "err");
    setRunning(r.ok); showOut(r.output);
  });
  $("live-stop").addEventListener("click", async () => {
    msg($("live-msg"), "stopping and analysing…");
    const r = await api("POST", "/api/live/stop");
    setRunning(false); showOut(r.output);
    msg($("live-msg"), r.ok ? "wrote sessions/" + r.session : (r.message || r.error), r.ok ? "ok" : "err");
    if (r.ok) loadSessions(r.session);
  });
}

// ------------------------------------------------------------------ secagent

let pollTimer = null;

async function loadRuns() {
  const r = await api("GET", "/api/secagent/runs");
  const body = $("runs"); body.replaceChildren();
  for (const run of (r.runs || []).slice(0, 25)) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    const a = el("a", run.id); a.href = "#" + encodeURIComponent(run.id);
    a.addEventListener("click", (ev) => { ev.preventDefault(); watchRun(run.id); });
    td.appendChild(a);
    tr.append(td, el("td", run.sample ?? "(cli)"), el("td", run.mode ?? ""), el("td", run.router ?? ""));
    body.appendChild(tr);
  }
}

const VERDICTS = { FIXED: "Proven fixed", STILL_OPEN: "Still open", UNKNOWN: "Unknown" };

function renderProof(r) {
  const rows = r.verdicts || [];
  $("rv-proof").hidden = !rows.length;
  const counts = { FIXED: 0, STILL_OPEN: 0, UNKNOWN: 0 };
  const packages = new Map();
  for (const v of rows) {
    if (!(v.verdict in counts)) continue;
    counts[v.verdict] += 1;
    if (!packages.has(v.package)) packages.set(v.package, { from: v.from, to: v.to, FIXED: 0, STILL_OPEN: 0, UNKNOWN: 0 });
    packages.get(v.package)[v.verdict] += 1;
  }
  $("rv-proof-note").textContent =
    `${rows.length} CVEs before. ${r.rolled_back ? "The proposed change was rolled back, so all are still open. It would have given" : "After the change"}: ` +
    `${counts.FIXED} proven fixed, ${counts.STILL_OPEN} still open, ${counts.UNKNOWN} unknown. Unknown means not proven fixed.` +
    ((r.unscanned_versions || []).length ? ` Not checked for newer CVEs: ${r.unscanned_versions.join(", ")}.` : "");

  const body = $("rv-proof-packages"); body.replaceChildren();
  for (const [name, p] of packages) {
    const action = (r.plan || []).find((a) => a.package === name) || {};
    const change = el("td", `${p.from} → ${p.to || "?"}`);
    if (action.note) change.appendChild(el("div", action.note, "hint"));
    const tr = document.createElement("tr");
    tr.append(el("td", name), change, el("td", p.FIXED + p.STILL_OPEN + p.UNKNOWN),
      el("td", p.FIXED), el("td", p.STILL_OPEN), el("td", p.UNKNOWN), el("td", action.breaking_risk || "unknown"));
    body.appendChild(tr);
  }
  const cves = $("rv-proof-cves"); cves.replaceChildren();
  for (const v of rows) {
    const verdict = document.createElement("td");
    verdict.appendChild(el("span", VERDICTS[v.verdict] || v.verdict, "pill v-" + v.verdict));
    const tr = document.createElement("tr");
    tr.append(el("td", v.cve), el("td", v.package), verdict, el("td", v.evidence));
    cves.appendChild(tr);
  }
}

function renderAiReview(r) {
  const items = r.ai_review || [];
  $("rv-ai").hidden = !items.length;
  const box = $("rv-ai-list"); box.replaceChildren();
  for (const item of items) {
    banner(box, item.accepted ? `Passed: nothing in the ${item.source} contradicts the evidence.`
      : `Blocked: the ${item.source} contradicts the evidence, so it was left out of the report.`, item.accepted ? "info" : "err");
    box.appendChild(el("blockquote", item.text, item.accepted ? "ai" : "ai blocked"));
    const why = document.createElement("ul");
    for (const p of item.problems || []) why.appendChild(el("li", "It " + p + "."));
    if (why.children.length) box.appendChild(why);
  }
}

function renderRun(r) {
  $("run-view").hidden = false;
  $("rv-id").textContent = r.run_id;
  const st = $("rv-state");
  st.textContent = r.running ? (r.awaiting_approval ? "waiting for approval" : "running") : "finished";
  st.className = "pill " + (r.running ? "run" : "done");

  const b = $("rv-banners"); b.replaceChildren();
  if (r.rolled_back) banner(b, `Rolled back: ${r.tests_passed === false ? "the project's test command failed" : "known CVEs remained"}, so the branch was reset and the original versions are restored.`, "warn");
  if (r.degraded) banner(b, "Degraded: the router failed twice, so the run used the fixed safe order instead of router decisions.", "warn");
  if (r.decision === "rejected") banner(b, "Rejected: no upgrade edits were made.", "info");
  if (r.router && r.router !== "llm") banner(b, `Router decisions came from the mock script ${r.router}.jsonl, not an LLM.`, "info");
  if (r.timed_out) banner(b, "Timed out: the run took too long, so it and its child processes were stopped.", "err");
  else if (!r.running && r.returncode && r.returncode !== 0) banner(b, `secagent exited with code ${r.returncode}. See process output.`, "err");

  $("rv-approval").hidden = !r.awaiting_approval;
  const plan = $("rv-plan"); plan.replaceChildren();
  for (const a of r.plan || []) plan.appendChild(el("li", `${a.manifest}: ${a.package} ${a.from} → ${a.to} (breaking change risk: ${a.breaking_risk || "unknown"})`));

  renderProof(r);
  renderAiReview(r);

  const tl = $("rv-timeline"); tl.replaceChildren();
  for (const h of r.timeline || []) {
    const li = document.createElement("li");
    li.append(el("strong", h.agent), el("span", " — " + (h.reason || "")), el("span", " " + (h.ts || ""), "hint"));
    tl.appendChild(li);
  }
  if (!tl.children.length) tl.appendChild(el("li", r.running ? "waiting for the first step…" : "no steps", "hint"));

  $("rv-branch").textContent = r.branch
    ? (r.rolled_back ? `(proposed change; ${r.branch} was rolled back, so this is no longer on it)` : `(${r.branch})`)
    : "";
  $("rv-diff").textContent = r.diff || (r.running ? "(run in progress)" : "(no diff: no upgrade was applied)");
  if (r.report_html) $("rv-report").innerHTML = r.report_html; // server-escaped Markdown
  else $("rv-report").textContent = r.running ? "(run in progress)" : "(no report)";
  $("rv-out").textContent = (r.output || []).join("\n");
}

async function watchRun(id) {
  if (pollTimer) clearTimeout(pollTimer);
  $("rv-report").textContent = ""; $("rv-diff").textContent = "";
  const tick = async () => {
    const r = await api("GET", "/api/secagent/runs/" + encodeURIComponent(id));
    if (!r.ok) { msg($("sa-msg"), r.error || "run not found", "err"); return; }
    renderRun(r);
    if (r.running) pollTimer = setTimeout(tick, 700);
    else loadRuns();
  };
  await tick();
  $("rv-approve").onclick = () => answer(id, "approve");
  $("rv-reject").onclick = () => answer(id, "reject");
}

async function answer(id, decision) {
  const f = new FormData(); f.append("decision", decision);
  const r = await api("POST", `/api/secagent/runs/${encodeURIComponent(id)}/approve`, f);
  if (!r.ok) msg($("sa-msg"), r.error, "err");
  $("rv-approval").hidden = true;
}

function initSecagent() {
  loadRuns();
  api("GET", "/api/secagent/agents").then((r) => {
    const ul = $("agents"); ul.replaceChildren();
    if (!r.ok) { ul.appendChild(el("li", r.error, "hint")); return; }
    for (const a of r.agents) {
      const li = document.createElement("li");
      li.append(el("strong", a.name), el("span", ": " + a.description));
      ul.appendChild(li);
    }
  });
  $("sa-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    msg($("sa-msg"), "starting…");
    const r = await api("POST", "/api/secagent/run", new FormData(ev.target));
    if (!r.ok) { msg($("sa-msg"), r.error, "err"); return; }
    msg($("sa-msg"), "started run " + r.run_id, "ok");
    watchRun(r.run_id);
    $("run-view").scrollIntoView({ behavior: "smooth", block: "start" });
  });
}

document.addEventListener("DOMContentLoaded", () => {
  initStatus();
  initHelp();
  const page = document.body.dataset.page;
  if (page === "metrics") initMetrics();
  if (page === "secagent") initSecagent();
});
