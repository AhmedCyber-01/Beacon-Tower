"use strict";
// NIGHTWATCH dashboard. Everything from the API is inserted with textContent, never as HTML.
// It only calls the read-only /dashboard-api routes: no login and no API key.

const REFRESH_MS = 15000;
const NS = "http://www.w3.org/2000/svg";
const view = document.getElementById("view");
const notice = document.getElementById("notice");
let timer = null;
let renderToken = 0;

const fmt = n => (n === null || n === undefined ? "—" : Number(n).toLocaleString());
const when = iso => (iso ? new Date(iso).toLocaleString() : "Never");

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}
function svg(tag, attrs, text) {
  const node = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, String(v));
  if (text !== undefined) node.textContent = String(text);
  return node;
}
function add(parent, ...children) {
  for (const c of children) if (c) parent.appendChild(c);
  return parent;
}
function demoBadge(isDemo) {
  return isDemo ? el("span", "DEMO DATA", "badge demo") : null;
}
function stateBadge(state) {
  const good = ["healthy", "success", "confirmed"];
  const warn = ["degraded", "partial", "rate_limited", "running"];
  const bad = ["failed", "blocked", "misconfigured", "refuted"];
  const cls = good.includes(state) ? "ok" : warn.includes(state) ? "warn" : bad.includes(state) ? "bad" : "";
  return el("span", String(state || "unknown").replace(/_/g, " "), `badge ${cls}`);
}
function scoreBadge(value) {
  const cls = value === null || value === undefined ? "" : value >= 75 ? "hi" : value >= 45 ? "mid" : "";
  return el("span", value === null || value === undefined ? "—" : value, `score ${cls}`);
}
function cell(content, className) {
  const td = el("td", undefined, className);
  if (content instanceof Node) td.appendChild(content);
  else td.textContent = content === null || content === undefined ? "—" : String(content);
  return td;
}
function table(headers, rows, emptyText) {
  const wrap = el("div", undefined, "wrap");
  if (!rows.length) return add(wrap, el("div", emptyText, "empty"));
  const t = el("table");
  const head = el("tr");
  for (const h of headers) head.appendChild(el("th", h));
  add(t, add(el("thead"), head), add(el("tbody"), ...rows));
  return add(wrap, t);
}
function tr(cells, onClick) {
  const row = el("tr", undefined, onClick ? "click" : "");
  for (const c of cells) row.appendChild(c instanceof HTMLElement && c.tagName === "TD" ? c : cell(c));
  if (onClick) {
    row.tabIndex = 0;
    row.addEventListener("click", onClick);
    row.addEventListener("keydown", e => { if (e.key === "Enter") onClick(); });
  }
  return row;
}
function panel(title, tag, ...body) {
  const head = add(el("div", undefined, "panel-head"), el("h2", title));
  if (tag) head.appendChild(el("span", tag, "tag"));
  return add(el("section", undefined, "panel"), head, ...body);
}
function pageHead(eyebrow, title, sub, isLive = true) {
  const left = add(el("div"), el("div", eyebrow, "eyebrow"), el("h1", title));
  if (sub) left.appendChild(el("p", sub, "sub"));
  const live = add(el("div", undefined, "live"), el("span", undefined, "dot"), el("span", "LIVE · REFRESHES EVERY 15 S"));
  return add(el("header", undefined, "head"), left, isLive ? live : null);
}
function tile(label, value, note) {
  const t = add(el("div", undefined, "tile"), el("small", label), el("b", value));
  if (note) t.appendChild(el("small", note));
  return t;
}

async function api(path) {
  const response = await fetch(`/dashboard-api${path}`, { cache: "no-store" });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.detail || `HTTP ${response.status}`);
  return body;
}
function setNotice(message) {
  notice.hidden = !message;
  notice.textContent = message || "";
}
function go(path) { location.hash = `#/${path}`; }
function mount(...nodes) { view.replaceChildren(...nodes); }

// ---------- views ----------

async function overview() {
  const [summary, records, top] = await Promise.all([
    api("/summary"), api("/records?limit=12"), api("/observables?limit=8&sort=confidence"),
  ]);
  const t = summary.totals;
  const tiles = add(el("div", undefined, "tiles"),
    tile("Active sources", fmt(t.active_sources), `${fmt(t.configured_sources)} configured`),
    tile("Failed sources", fmt(t.failed_sources), `${fmt(t.degraded_sources)} degraded`),
    tile("Records", fmt(t.unique_records), `${fmt(t.duplicate_records)} duplicates`),
    tile("Errors, 24 h", fmt(t.errors_24h), `${fmt(t.successful_jobs_24h)} good runs`));
  const feed = el("div");
  if (!records.items.length) feed.appendChild(el("div", "Nothing collected yet.", "empty"));
  for (const r of records.items) {
    const item = el("div", undefined, "feed-item");
    const title = el("b", r.title);
    const meta = add(el("small", `${r.source_name} · ${when(r.published_at || r.collected_at)} `), demoBadge(r.is_demo));
    add(item, title, meta);
    feed.appendChild(item);
  }
  const rows = top.items.map(o => tr([
    scoreBadge(o.confidence), el("span", o.type, "badge"), cell(o.defanged_value, "mono"),
    add(el("span"), demoBadge(o.is_demo)),
  ], () => go(`indicators/${o.id}`)));
  mount(
    pageHead("Overview", "Live threat feed", "Newest collected reports and the indicators I trust most."),
    tiles,
    add(el("div", undefined, "grid"),
      panel("Live feed", "NEWEST", feed),
      panel("Top indicators", "BY CONFIDENCE", table(["Score", "Type", "Value", ""], rows, "No indicators scored yet."))),
  );
}

async function indicators() {
  const state = indicators.state;
  const params = new URLSearchParams({ limit: "40", sort: state.sort });
  if (state.q) params.set("q", state.q);
  if (state.type) params.set("type", state.type);
  const page = await api(`/observables?${params}`);
  const search = el("input"); search.placeholder = "Search value…"; search.value = state.q; search.maxLength = 200;
  const type = el("select");
  for (const v of ["", "ipv4", "domain", "url", "ipv6", "sha256", "sha1", "md5", "email", "cve", "btc"]) {
    const o = el("option", v || "All types"); o.value = v; type.appendChild(o);
  }
  type.value = state.type;
  const sort = el("select");
  for (const [v, l] of [["confidence", "Highest confidence"], ["recent", "Most recent"]]) {
    const o = el("option", l); o.value = v; sort.appendChild(o);
  }
  sort.value = state.sort;
  const apply = () => { state.q = search.value.trim(); state.type = type.value; state.sort = sort.value; render(true); };
  search.addEventListener("keydown", e => { if (e.key === "Enter") apply(); });
  type.addEventListener("change", apply);
  sort.addEventListener("change", apply);
  const rows = page.items.map(o => tr([
    scoreBadge(o.confidence), el("span", o.type, "badge"), cell(o.defanged_value, "mono"),
    o.source_count, when(o.last_seen), add(el("span"), demoBadge(o.is_demo)),
  ], () => go(`indicators/${o.id}`)));
  mount(
    pageHead("Indicators", "Indicators of compromise", `${fmt(page.total)} matching`),
    add(el("div", undefined, "filters"), search, type, sort),
    panel("Indicators", "CLICK FOR DETAIL",
      table(["Score", "Type", "Value", "Sources", "Last seen", ""], rows, "No indicators match.")),
  );
}
indicators.state = { q: "", type: "", sort: "confidence" };

async function indicatorDetail(id) {
  const o = await api(`/observables/${encodeURIComponent(id)}`);
  const back = el("a", "← all indicators", "muted"); back.href = "#/indicators";
  const kv = el("dl", undefined, "kv");
  const pairs = [["Type", o.type], ["Value (defanged)", o.defanged_value], ["First seen", when(o.first_seen)],
    ["Last seen", when(o.last_seen)], ["Sources", `${o.source_count}: ${o.sources.join(", ")}`], ["Sightings", o.sighting_count]];
  for (const [k, v] of pairs) add(kv, el("dt", k), el("dd", v, k.startsWith("Value") ? "mono" : ""));
  const score = o.score || {};
  const comps = score.components || {};
  const bars = el("div");
  for (const name of ["reliability", "corroboration", "recency", "enrichment"]) {
    const c = comps[name];
    const v = c && typeof c === "object" ? c.value : c;
    if (typeof v !== "number") continue;
    const pct = Math.max(0, Math.min(100, v * 100));
    const bar = add(el("div", undefined, "bar"), add(el("i"))); bar.firstChild.style.width = `${pct}%`;
    add(bars, add(el("div", undefined, "bar-row"), el("span", name.replace("_", " ")), bar, el("span", v.toFixed ? v.toFixed(2) : v, "mono")));
  }
  if (!bars.childNodes.length) bars.appendChild(el("div", "No score breakdown yet.", "empty"));
  const scoreBox = add(el("div"), add(el("div", undefined, "big-score"), document.createTextNode(score.score ?? "—")),
    el("small", score.scored_at ? `Scored ${when(score.scored_at)} · ${score.formula_version || ""}` : "Not scored yet", "muted"), bars);
  const links = o.links.map(l => tr([el("span", l.kind, "badge"), l.target_name, l.source_count, l.valid_to ? "expired" : "active"],
    l.target_type === "entity" ? () => go(`actors/${l.target_id}`) : null));
  const attack = o.attack.map(a => tr([cell(a.technique_id, "mono keep"), cell(a.name, "keepword"), cell(a.tactic, "keepword"), cell(a.snippet, "muted")]));
  const sightings = o.sightings.slice(0, 10).map(s => add(el("div", undefined, "quote"), el("div", s.snippet), el("small", `${s.source_name} · ${when(s.seen_at)}`, "muted")));
  const sightBox = el("div"); sightings.length ? add(sightBox, ...sightings) : sightBox.appendChild(el("div", "No sightings.", "empty"));
  mount(
    add(el("div"), back),
    pageHead("Indicator", o.defanged_value, undefined),
    add(el("div", undefined, "badges"), demoBadge(o.is_demo)),
    add(el("div", undefined, "grid"),
      add(el("div"), panel("Details", null, kv), panel("Evidence", "SNIPPETS FROM SOURCES", sightBox)),
      add(el("div"), panel("Confidence score", "0–100", scoreBox),
        panel("Linked actors, malware, CVEs", "2+ SOURCES", table(["Kind", "Name", "Sources", "State"], links, "No corroborated links.")),
        panel("ATT&CK techniques", null, table(["Id", "Name", "Tactic", "Evidence"], attack, "None mapped.")))),
  );
}

async function actors() {
  const list = await api("/entities");
  const rows = list.map(e => tr([el("span", e.kind, "badge"), e.name, e.mention_count, when(e.last_seen), add(el("span"), demoBadge(e.is_demo))],
    () => go(`actors/${e.id}`)));
  mount(pageHead("Actors & malware", "Actors, malware families and campaigns", `${list.length} tracked`),
    panel("Entities", "CLICK FOR DETAIL", table(["Kind", "Name", "Mentions", "Last seen", ""], rows, "No entities yet.")));
}

async function actorDetail(id) {
  const e = await api(`/entities/${encodeURIComponent(id)}`);
  const back = el("a", "← all actors", "muted"); back.href = "#/actors";
  const kv = el("dl", undefined, "kv");
  for (const [k, v] of [["Kind", e.kind], ["Aliases", e.aliases.join(", ") || "none"], ["Mentions", e.mention_count], ["First seen", when(e.first_seen)], ["Last seen", when(e.last_seen)]])
    add(kv, el("dt", k), el("dd", v));
  const ind = e.indicators.map(i => tr([scoreBadge(i.confidence), el("span", i.obs_type, "badge"), cell(i.defanged_value, "mono"), i.source_count],
    () => go(`indicators/${i.observable_id}`)));
  const tech = e.techniques.map(t => tr([cell(t.technique_id, "mono"), t.name, t.tactic, t.records]));
  const graphBtn = el("a", "Show in graph", "btn"); graphBtn.href = `#/graph/${e.id}`;
  mount(add(el("div"), back), pageHead(e.kind, e.name, undefined), add(el("div", undefined, "badges"), demoBadge(e.is_demo), graphBtn),
    add(el("div", undefined, "grid"),
      add(el("div"), panel("Details", null, kv), panel("ATT&CK techniques", null, table(["Id", "Name", "Tactic", "Records"], tech, "None mapped."))),
      panel("Linked indicators", "2+ SOURCES", table(["Score", "Type", "Value", "Sources"], ind, "No corroborated indicators."))));
}

const KIND_COLOR = { "threat-actor": "#e0334c", malware: "#f0b968", campaign: "#a98bff", cve: "#7f98b3" };
async function graphView(entityId) {
  const g = await api(entityId ? `/graph?entity_id=${encodeURIComponent(entityId)}` : "/graph");
  const W = 1000, H = 620;
  const canvas = svg("svg", { class: "graph", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Entity and indicator graph" });
  const ents = g.nodes.filter(n => n.id.startsWith("e"));
  const pos = {};
  ents.forEach((n, i) => {
    const a = (2 * Math.PI * i) / Math.max(1, ents.length);
    pos[n.id] = ents.length === 1 ? { x: W / 2, y: H / 2 } : { x: W / 2 + 190 * Math.cos(a), y: H / 2 + 170 * Math.sin(a) };
  });
  const byEntity = {};
  for (const e of g.edges) (byEntity[e.source] = byEntity[e.source] || []).push(e.target);
  for (const [eid, targets] of Object.entries(byEntity)) {
    const c = pos[eid]; if (!c) continue;
    targets.forEach((t, i) => {
      if (pos[t]) return;
      const a = (2 * Math.PI * i) / targets.length + 0.3;
      const r = 70 + (i % 3) * 22;
      pos[t] = { x: Math.max(30, Math.min(W - 30, c.x + r * Math.cos(a) * 1.4)), y: Math.max(24, Math.min(H - 24, c.y + r * Math.sin(a))) };
    });
  }
  for (const e of g.edges) {
    const a = pos[e.source], b = pos[e.target]; if (!a || !b) continue;
    canvas.appendChild(svg("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, stroke: e.expired ? "#4a3a40" : "#8f1f31", "stroke-width": Math.min(4, 1 + e.sources * 0.7), "stroke-dasharray": e.expired ? "4 4" : "" }));
  }
  for (const n of g.nodes) {
    const p = pos[n.id]; if (!p) continue;
    const isEntity = n.id.startsWith("e");
    const group = svg("g", { class: "node", tabindex: 0 });
    group.appendChild(svg("circle", { cx: p.x, cy: p.y, r: isEntity ? 15 : 7, fill: isEntity ? (KIND_COLOR[n.kind] || "#e0334c") : "#1c1217", stroke: isEntity ? "#fff" : "#e0334c", "stroke-width": isEntity ? 1.5 : 1 }));
    const label = n.label.length > 30 ? `${n.label.slice(0, 29)}…` : n.label;
    group.appendChild(svg("text", { x: p.x, y: p.y + (isEntity ? 30 : 20), "text-anchor": "middle", fill: isEntity ? "#efe6e9" : "#9a8a90", "font-size": isEntity ? 12 : 10 }, label));
    const open = () => go(isEntity ? `actors/${n.ref}` : `indicators/${n.ref}`);
    group.addEventListener("click", open);
    group.addEventListener("keydown", e => { if (e.key === "Enter") open(); });
    canvas.appendChild(group);
  }
  const legend = el("div", undefined, "legend");
  for (const [k, c] of Object.entries(KIND_COLOR)) { const i = el("i"); i.style.background = c; add(legend, add(el("span"), i, document.createTextNode(k))); }
  legend.appendChild(el("span", "Line thickness = number of independent sources. Dashed = expired."));
  const anyDemo = g.nodes.some(n => n.is_demo);
  mount(pageHead("Graph", "Who is linked to what", "Only links that 2+ independent sources agreed on are drawn.", false),
    anyDemo ? add(el("p"), demoBadge(true), document.createTextNode(" Some of these nodes come from demo data.")) : null,
    g.nodes.length ? add(el("div", undefined, "graph-wrap"), canvas) : el("div", "No corroborated links yet. They show up once two sources mention the same indicator and actor.", "empty"),
    legend);
}

async function collectors() {
  const s = await api("/summary");
  const rows = s.sources.map(x => tr([
    x.source_name, stateBadge(x.enabled ? x.health : "disabled"), fmt(x.records),
    Number(x.reliability_rating ?? 0).toFixed(2), when(x.last_successful_run),
    x.last_error_message ? `${x.last_error_type || "Error"}: ${x.last_error_message}` : "None",
  ]));
  const runs = s.recent_runs.map(r => tr([r.source_name, stateBadge(r.status), when(r.started_at), fmt(r.fetched), fmt(r.new), fmt(r.rejected)]));
  const errs = s.recent_errors.map(e => tr([when(e.occurred_at), e.source_name, String(e.error_type || "").replace(/_/g, " "), e.message]));
  mount(pageHead("Collectors", "Collector health", "Where the data comes from and whether it is still arriving."),
    panel("Sources", null, table(["Source", "State", "Records", "Reliability", "Last success", "Last error"], rows, "No sources configured.")),
    panel("Recent runs", null, table(["Source", "Status", "Started", "Fetched", "New", "Rejected"], runs, "No runs yet.")),
    panel("Recent errors", null, table(["When", "Source", "Type", "Message"], errs, "No collection errors recorded.")));
}

// ---------- router ----------

function parse() {
  const parts = (location.hash.replace(/^#\/?/, "") || "overview").split("/");
  return { name: parts[0], arg: parts[1] };
}
async function render(quiet) {
  const token = ++renderToken;
  const { name, arg } = parse();
  for (const a of document.querySelectorAll(".nav-item")) a.classList.toggle("active", a.dataset.view === (name === "actors" ? "actors" : name));
  try {
    const run = {
      overview, indicators: () => (arg ? indicatorDetail(arg) : indicators()),
      actors: () => (arg ? actorDetail(arg) : actors()), graph: () => graphView(arg), collectors,
    }[name] || overview;
    await run();
    if (token === renderToken) setNotice("");
  } catch (error) {
    if (token === renderToken) {
      setNotice(`Could not load this page: ${error.message}. I will retry automatically.`);
      if (!quiet && !view.firstChild) mount(el("div", "Loading failed.", "empty"));
    }
  }
}
window.addEventListener("hashchange", () => render(false));
render(false);
timer = setInterval(() => {
  const { name, arg } = parse();
  if (name === "graph" || (name === "indicators" && !arg && document.activeElement && document.activeElement.tagName === "INPUT")) return;
  render(true);
}, REFRESH_MS);
