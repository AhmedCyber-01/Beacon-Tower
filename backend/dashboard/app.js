// Beacon-Tower dashboard. Everything from the API is inserted with textContent, never as HTML.
// It only calls the read-only /dashboard-api routes.
import { BUOYS, createLighthouse } from "./lighthouse.js";
import { createScene, PART_COLORS } from "./scene.js";

const PUBLIC = document.documentElement.hasAttribute("data-public"); // my public site has no database behind it
const REFRESH_MS = 15000;
const PAGE = 100;
const MAX_SLABS = 400;
const HIGH = 75;
const FIRST_DAYS = 14; // "look at first" means CISA listed it as exploited this recently
const THING = PUBLIC ? "CVE" : "indicator"; // the public site only has CVEs
const CVE_ID = /^CVE-\d{4}-\d{4,9}$/;
const $ = id => document.getElementById(id);
const view = $("view");
const store = { items: [], total: 0, summary: null, records: [], entities: [], graph: { nodes: [], edges: [] }, key: "" };
const filter = { q: "", type: "", first: false };
let token = 0;
let shown = "";
let field = null; // the slab scene
let sea = null; // the lighthouse scene
const buoys = { list: [], pin: -1, sweeping: true, preview: false };

// ---------- small helpers ----------
function el(tag, props = {}, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "text") node.textContent = String(v);
    else if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, String(v));
  }
  node.append(...kids.filter(x => x !== null && x !== undefined && x !== false));
  return node;
}
const num = n => (n === null || n === undefined ? "0" : Number(n).toLocaleString());
const plural = (n, one, many = `${one}s`) => `${num(n)} ${Number(n) === 1 ? one : many}`;
const demo = is => (is ? el("span", { class: "demo", text: "DEMO DATA" }) : null);
function ago(iso) {
  if (!iso) return "never";
  const s = (Date.now() - new Date(iso)) / 1000;
  if (s < 90) return "just now";
  for (const [size, unit] of [[86400, "day"], [3600, "hour"], [60, "minute"]]) if (s >= size) return `${plural(Math.floor(s / size), unit)} ago`;
  return "just now";
}
const time = iso => el("time", { datetime: iso, title: iso ? new Date(iso).toLocaleString() : null, text: ago(iso) });
const go = path => { location.hash = `#/${path}`; };
async function api(path) {
  if (PUBLIC) return (await import("./site-data.js")).siteApi(path);
  const res = await fetch(`/dashboard-api${path}`, { cache: "no-store" });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(typeof body.detail === "string" ? body.detail : `the server answered ${res.status}`), { status: res.status });
  return body;
}
function show(node) {
  const old = view.querySelector(".pane");
  const top = old ? old.scrollTop : 0;
  const here = location.hash;
  const same = shown === here;
  shown = here;
  if (!same) node.classList.add("enter");
  view.replaceChildren(node);
  if (same) node.scrollTop = top;
  else if (innerWidth < 860) scrollTo(0, 0);
}
const pane = (...kids) => el("div", { class: "pane" }, ...kids);

// What to look at first: attackers already use it, and CISA listed it in the last two weeks.
const lookFirst = () => store.items
  .filter(o => o.exploited_since && Date.now() - new Date(o.exploited_since) < FIRST_DAYS * 864e5)
  .sort((a, b) => new Date(b.exploited_since) - new Date(a.exploited_since) || b.confidence - a.confidence);

// A row that turns the lamp to its slab while it is pointed at.
function row(o) {
  const hover = on => () => field?.setHover(on ? o.id : null);
  return el("li", {}, el("button", {
    class: "row", type: "button", "data-id": o.id, onclick: () => go(`indicators/${PUBLIC ? o.value : o.id}`),
    onpointerenter: hover(true), onpointerleave: hover(false), onfocus: hover(true), onblur: hover(false),
  },
    el("span", { class: `n${(o.confidence ?? 0) >= HIGH ? " hi" : ""}`, text: o.confidence ?? "–" }),
    el("span", { class: "mono cut", text: o.defanged_value, title: o.defanged_value }),
    el("span", { class: "t" }, PUBLIC ? "" : `${o.type}  `, demo(o.is_demo)),
    o.name ? el("small", { text: o.name }) : null,
  ));
}

// ---------- shared data ----------
async function load() {
  const [summary, records, first, entities, graph] = await Promise.all([
    api("/summary"), api("/records?limit=8"), api(`/observables?limit=${PAGE}&sort=confidence`), api("/entities"), api("/graph"),
  ]);
  if (PUBLIC) graph.nodes = graph.edges = []; // no actor or link pages there
  const items = first.items;
  const wanted = Math.min(first.total, MAX_SLABS);
  const rest = [];
  for (let o = PAGE; o < wanted; o += PAGE) rest.push(api(`/observables?limit=${PAGE}&offset=${o}&sort=confidence`));
  for (const page of await Promise.all(rest)) items.push(...page.items);
  Object.assign(store, { summary, records: records.items, items, total: first.total, entities, graph });
  const key = JSON.stringify([items.map(o => [o.id, o.confidence]), graph]);
  const changed = key !== store.key;
  store.key = key;
  buoys.list = groupSources(summary.sources);
  sea?.setStates(shownSources().map(s => s.state));
  if (changed) field?.setData({ items, graph, });
}

// ---------- pages ----------
function watch() {
  const t = store.summary.totals;
  const first = lookFirst();
  if (!store.total) {
    show(pane(el("h1", { text: "Nothing on watch yet" }), el("p", { class: "lead", text: "Each buoy is one source. They show up here once the collectors bring in their first reports." })));
    return;
  }
  show(pane(
    el("h1", { text: `${plural(store.total, THING)} on watch. ${first.length ? `${num(first.length)} to look at first.` : "Nothing newly exploited."}` }),
    el("p", { class: "lead" }, `Each buoy is one source: ${num(t.active_sources)} switched on, ${num(t.failed_sources) === "0" ? "none" : num(t.failed_sources)} failing. Move over the water to steer the lamp. `, el("a", { class: "link", href: "#/collectors", text: "See every source" })),
    first.length
      ? el("section", {}, el("h2", { text: "Look at first" }),
        el("p", { class: "hint", text: `Attackers already use these, and CISA listed them in the last ${FIRST_DAYS} days. Newest first.` }),
        el("ol", { class: "list" }, ...first.slice(0, 5).map(row)),
        first.length > 5 ? el("p", { class: "hint" }, el("a", { class: "link", href: "#/indicators", onclick: () => { filter.first = true; }, text: `See all ${num(first.length)}` })) : null)
      : el("section", {}, el("h2", { text: "Highest confidence" }), el("ol", { class: "list" }, ...store.items.slice(0, 5).map(row))),
    store.records.length ? el("section", {}, el("h2", { text: "Latest reports" }), el("ul", { class: "says" }, ...store.records.slice(0, 5).map(r =>
      el("li", {}, el("p", { text: r.title }), el("small", {}, `${r.source_name}, `, time(r.published_at || r.collected_at), " ", demo(r.is_demo)))))) : null,
  ));
}

const askedCve = () => { const q = filter.q.toUpperCase(); return CVE_ID.test(q) ? q : null; };
async function indicators(mine) {
  const params = new URLSearchParams({ limit: String(PAGE), sort: "confidence" });
  // People paste defanged values, so undo that before asking the API.
  if (filter.q) params.set("q", filter.q.replace(/\[\.\]/g, ".").replace(/\[@\]/g, "@").replace(/^hxxp/i, "http"));
  if (filter.type) params.set("type", filter.type);
  const first = lookFirst();
  if (!first.length) filter.first = false;
  const chosen = filter.first ? first.filter(o => `${o.value} ${o.name || ""}`.toLowerCase().includes((params.get("q") || "").toLowerCase())) : null;
  const page = chosen ? { items: chosen, total: chosen.length } : filter.q || filter.type ? await api(`/observables?${params}`) : { items: store.items.slice(0, PAGE), total: store.total };
  if (mine !== token) return;
  const counts = new Map();
  for (const o of store.items) counts.set(o.type, (counts.get(o.type) || 0) + 1);
  const pick = (type, label, n, top = false) => el("button", {
    class: "pick", type: "button", "aria-pressed": filter.first === top && filter.type === type,
    onclick: () => { filter.type = type; filter.first = top; render().then(() => [...view.querySelectorAll(".pick")].find(b => b.getAttribute("aria-pressed") === "true")?.focus()); },
  }, label, n ? el("i", { text: n }) : null);
  field?.setMatch(filter.q || filter.type || filter.first ? new Set(page.items.map(o => o.id)) : null);
  const partial = store.total > store.items.length;
  const wanted = PUBLIC && askedCve();
  show(pane(
    el("h1", { text: filter.q ? `${plural(page.total, filter.type ? `${filter.type} match` : "match", filter.type ? `${filter.type} matches` : "matches")} for “${filter.q}”` : filter.first ? `${num(page.total)} to look at first` : filter.type ? plural(page.total, `${filter.type} indicator`) : plural(page.total, THING) }),
    el("p", { class: "lead", text: filter.first ? `Attackers already use these, and CISA listed them in the last ${FIRST_DAYS} days. Newest first.` : `Taller slabs have higher confidence, and a red top means ${HIGH} or more. ${PUBLIC ? "" : "Choosing a type lowers the rest."}` }),
    el("div", { class: "picks", role: "group", "aria-label": "Filter the list" }, pick("", "All"), first.length ? pick("", "Look at first", first.length, true) : null, ...(PUBLIC ? [] : [...counts]).sort((a, b) => b[1] - a[1]).map(([t, n]) => pick(t, t, partial ? 0 : n))),
    page.items.length ? el("ol", { class: "list" }, ...page.items.map(row))
      : wanted ? el("p", { class: "empty" }, "It isn't in this list, but I can still ask the official sources. ", el("a", { class: "link", href: `#/indicators/${wanted}`, text: `Look up ${wanted}` }))
      : el("p", { class: "empty", text: PUBLIC ? "Nothing here matches that. A full number, like CVE-2021-44228, works for any CVE." : "No indicator matches that. Try part of the value, such as a domain ending." }),
    page.total > page.items.length ? el("p", { class: "hint", text: `Showing the first ${num(page.items.length)} of ${num(page.total)}. Search to narrow it down.` }) : null,
    partial ? el("p", { class: "hint", text: `The scene shows the ${num(store.items.length)} highest scores.` }) : null,
  ));
}

const PART_NAMES = { reliability: "Source reliability", corroboration: "Sources that agree", recency: "How recent it is", enrichment: "Outside lookups", cve_boost: "Known exploitation" };
// One indicator's score as a bar, with the reason for every part under it.
function working(o) {
  const comps = o.score?.components || {};
  const parts = Object.keys(PART_NAMES).filter(k => comps[k] && comps[k].points > 0).map(k => ({ name: k, label: PART_NAMES[k], points: comps[k].points, detail: comps[k].detail || [] }));
  field?.setStrata(o.id, parts);
  const bar = el("div", { class: "sum", role: "img", "aria-label": `Score ${o.score?.score ?? "not set"} out of 100` });
  const list = el("ul", { class: "parts" });
  for (const p of parts) {
    const seg = el("i"); seg.style.width = `${p.points}%`; seg.style.background = PART_COLORS[p.name]; bar.append(seg);
    list.append(part(p.name, p.label, p.points.toFixed(1), p.detail.join("; ")));
  }
  return parts.length ? el("section", {}, bar, list) : el("p", { class: "empty", text: "This one has not been scored yet." });
}
function part(name, label, points, why) {
  const dot = el("i"); dot.style.background = PART_COLORS[name];
  return el("li", {}, dot, el("span", { text: label }), el("b", { text: points }), el("small", { text: why }));
}

async function indicator(id, mine) {
  const o = await api(`/observables/${encodeURIComponent(id)}`);
  if (mine !== token) return;
  const score = o.score?.score;
  const quotes = [];
  const seen = new Set();
  for (const s of o.sightings) { const k = `${s.source_name}|${s.snippet}`; if (!seen.has(k)) { seen.add(k); quotes.push(s); } }
  const techniques = [...new Map(o.attack.map(a => [a.technique_id, a])).values()];
  show(pane(
    el("div", {}, el("a", { class: "back", href: "#/indicators", text: "All indicators" }), el("h1", { class: "value", text: o.defanged_value })),
    el("div", { class: "verdict" }, el("strong", { text: score ?? "–" }), el("p", {}, `out of 100. ${o.type}, seen by ${plural(o.source_count, "source")}, last ${ago(o.last_seen)}. `, demo(o.is_demo))),
    working(o),
    el("p", { class: "hint" }, el("a", { class: "link", href: "#/scoring", text: "How scoring works" })),
    el("section", {}, el("h2", { text: "Linked to" }),
      o.links.length ? el("ul", { class: "list" }, ...o.links.map(l => el("li", {}, el("button", { class: "row", type: "button", onclick: () => go(l.target_type === "entity" ? `actors/${l.target_id}` : `indicators/${l.target_id}`) },
        el("span", { class: "n", text: l.source_count }), el("span", { text: l.target_name }), el("span", { class: "t", text: `${l.kind.replace("-", " ")}${l.valid_to ? ", expired" : ""}` })))))
        : el("p", { class: "empty", text: "No link yet. A link needs two independent sources." }),
      o.links.length ? el("p", { class: "hint", text: "The number is how many independent sources made the link." }) : null),
    el("section", {}, el("h2", { text: "What the sources said" }),
      quotes.length ? el("ul", { class: "says" }, ...quotes.slice(0, 8).map(s => el("li", {}, el("p", { text: s.snippet }), el("small", {}, `${s.source_name}, `, time(s.seen_at))))) : el("p", { class: "empty", text: "No quotes stored." })),
    techniques.length ? el("section", {}, el("h2", { text: "ATT&CK techniques" }), el("ul", { class: "says" }, ...techniques.map(a => el("li", {}, el("p", {}, el("b", { text: a.name }), "  ", el("span", { class: "mono soft", text: a.technique_id })), el("small", { text: a.tactic.replace(/-/g, " ") }))))) : null,
  ));
}

// ---------- one CVE, on the public site ----------
const day = iso => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
const percent = p => `${p >= 0.995 ? "99+" : p < 0.01 ? "under 1" : Math.round(p * 100)}%`;
// Should it be fixed now? CISA's list decides first, then the chance of an attack, then severity.
function urgency(d) {
  const chance = d.epss?.epss;
  if (d.withdrawn) return ["", "Withdrawn", "This CVE number was taken back, so there is nothing to fix."];
  if (d.kev?.listed) return ["now", "Fix this first", `Attackers already use it.${d.kev.due ? ` CISA's deadline for US government agencies ${new Date(d.kev.due) < Date.now() ? "was" : "is"} ${day(d.kev.due)}.` : ""}`];
  const known = d.kev ? "It isn't on CISA's list of exploited CVEs" : "I couldn't check CISA's list of exploited CVEs";
  if (chance >= 0.1) return ["soon", "Fix this soon", `${known}, but the chance of an attack in the next 30 days is ${percent(chance)}.`];
  if (d.severity?.score >= 9) return ["soon", "Fix this soon", `${known}, but its severity is critical.`];
  if (!d.kev || !d.severity || chance === undefined) return ["", "Not enough facts yet", `${known}, and ${d.severity ? "there is no attack chance for it yet" : "it has no severity score yet"}.`];
  return ["", "Fix it with the normal updates", `${known}, and the chance of an attack in the next 30 days is ${percent(chance)}.`];
}
function advice(d) {
  const steps = [d.affected.some(a => a.fixed) ? "Update to the fixed version in the table." : "Open the official pages below and install the update the maker recommends."];
  if (d.kev?.listed) steps.push(`Look for signs of a break-in, because attackers already use it.${d.kev.check_for_break_in ? " CISA asks US agencies to do this check too." : ""}`);
  if (d.kev?.stop_using) steps.push("If no fix is possible, CISA says to stop using the product.");
  return steps;
}
async function cvePage(cve, mine) {
  const listed = store.items.find(o => o.value === cve);
  const back = () => el("div", {}, el("a", { class: "back", href: "#/indicators", text: "All CVEs" }), el("h1", { class: "value", text: cve }));
  if (view.querySelector("h1.value")?.textContent !== cve) show(pane(back(), el("p", { class: "lead", role: "status", text: "Asking the official sources…" })));
  const [d, o] = await Promise.all([
    import("./site-data.js").then(m => m.cveDetails(cve)).catch(error => { if (error.status === 404 && !listed) throw error; return null; }),
    listed ? api(`/observables/${listed.id}`) : null,
  ]);
  if (mine !== token) return;
  if (!d) {
    show(pane(back(), el("p", { class: "lead", text: `The official sources aren't answering right now, so I can't show the details.${o ? " This is what I already have." : " Please try again in a minute."}` }), o ? working(o) : null));
    return;
  }
  const fact = (name, value, note) => el("div", {}, el("dt", { text: name }), el("dd", {}, value, note ? el("small", { text: ` ${note}` }) : null));
  const [level, title, why] = urgency(d);
  const dates = [[d.published, "The CVE was published"], [d.kev?.added, "CISA confirmed that attackers use it"], [d.kev?.due, "CISA's deadline for US government agencies"]].filter(([when]) => when).sort((a, b) => a[0].localeCompare(b[0]));
  const said = o ? [...new Map(o.sightings.filter(s => !s.source_name.includes("KEV")).map(s => [s.source_name, s])).values()] : [];
  show(pane(
    back(),
    d.name ? el("p", { class: "lead name", text: d.name }) : null,
    el("div", { class: "urgent", "data-level": level }, el("b", { text: title }), el("span", { text: why })),
    el("dl", { class: "numbers" },
      fact("Severity (CVSS)", d.severity ? d.severity.score.toFixed(1) : "–", d.severity ? d.severity.label : "not scored yet"),
      fact("Chance of attack (EPSS)", d.epss?.epss === undefined ? "–" : percent(d.epss.epss), d.epss ? (d.epss.epss === undefined ? "no estimate yet" : "in the next 30 days") : "couldn't check"),
      o?.score ? fact("My score", o.score.score, "out of 100") : null,
      d.kev?.listed ? fact("Used by ransomware", d.kev.ransomware ? "Yes" : "Not known") : null),
    el("section", {}, el("h2", { text: "What is wrong" }), el("p", { class: "lead", text: d.description || "The record has no description yet." })),
    d.withdrawn ? null : el("section", {}, el("h2", { text: "Which versions are affected" }),
      d.affected.length ? el("table", { class: "fixes" }, el("thead", {}, el("tr", {}, ...["Product", "Affected", "Fixed in"].map(t => el("th", { text: t })))),
        el("tbody", {}, ...d.affected.map(a => el("tr", {}, el("td", { text: a.product }), el("td", { text: a.versions }), el("td", { text: a.fixed || "See the advisory" })))))
        : el("p", { class: "empty", text: "The official record doesn't list clear versions. The pages below may." }),
      d.affected_more ? el("p", { class: "hint", text: `${num(d.affected_more)} more in the official record.` }) : null),
    d.withdrawn ? null : el("section", {}, el("h2", { text: "What to do" }), el("ol", { class: "steps" }, ...advice(d).map(text => el("li", { text })))),
    dates.length ? el("section", {}, el("h2", { text: "Timeline" }), el("ul", { class: "says" }, ...dates.map(([when, what]) => el("li", {}, el("p", { text: day(when) }), el("small", { text: what }))))) : null,
    said.length ? el("section", {}, el("h2", { text: "Also mentioned by" }), el("ul", { class: "says" }, ...said.slice(0, 4).map(s => el("li", {}, el("p", { text: s.snippet }), el("small", {}, `${s.source_name}, `, time(s.seen_at)))))) : null,
    o ? el("section", {}, el("h2", { text: "How it got its score" }), working(o), el("p", { class: "hint" }, el("a", { class: "link", href: "#/scoring", text: "How scoring works" }))) : null,
    el("section", {}, el("h2", { text: "Official pages" }), el("ul", { class: "links" }, ...d.links.map(l => el("li", {}, el("a", { class: "link", href: l.url, target: "_blank", rel: "noopener noreferrer", text: l.name }))))),
  ));
}

// The numbers here are the defaults in backend/scoring/engine.py. A test keeps the two the same.
const RULES = [
  ["reliability", 35, "How much I trust the source. Each one has a letter from A (completely reliable) to E (unreliable). An A earns almost all of these points."],
  ["corroboration", 25, "One source on its own earns a fifth of these points. Five or more separate sources earn them all. Every CISA feed counts as the same source."],
  ["recency", 20, "These points fade with time. An IP address loses half in 14 days, a file hash in 180 days and a CVE in a year. A CVE that attackers already use fades four times slower."],
  ["enrichment", 20, "What VirusTotal, AbuseIPDB and the age of a domain say, when those lookups are switched on."],
];
const exampleOf = () => lookFirst()[0] || store.items[0];
async function scoring(mine) {
  const pick = exampleOf();
  const o = pick ? await api(`/observables/${pick.id}`) : null;
  if (mine !== token) return;
  const share = RULES.slice(0, 3).map(r => (r[1] / 0.8).toFixed(1));
  show(pane(
    el("h1", { text: "How I score out of 100" }),
    el("p", { class: "lead", text: "Each threat earns points in four parts, and I add them up. A higher score means I trust the warning more and look at it sooner." }),
    el("section", {}, el("h2", { text: "The four parts" }), el("ul", { class: "parts" }, ...RULES.map(([name, most, why]) => part(name, PART_NAMES[name], `up to ${most}`, why)))),
    el("section", {}, el("h2", { text: "Extra points for CVEs" }), el("ul", { class: "parts" },
      part("cve_boost", PART_NAMES.cve_boost, "up to 25", "15 points if CISA says attackers already use it, and up to 10 for the chance that they soon will (EPSS). These fade with time too. A score never goes above 100."))),
    el("section", {}, el("h2", { text: "When something is missing" }),
      el("p", { class: "lead", text: `If a part has no data, the other parts share its points, so a threat isn't marked down for something I couldn't check.${PUBLIC ? ` Those outside lookups don't cover CVEs, so on this site the first three parts are worth up to ${share[0]}, ${share[1]} and ${share[2]} here.` : ""}` })),
    o ? el("section", {}, el("h2", { text: "A real example" }),
      el("p", { class: "lead" }, el("a", { class: "link mono", href: `#/indicators/${PUBLIC ? o.value : o.id}`, text: o.defanged_value }), ` scored ${o.score?.score ?? "–"}. `, demo(o.is_demo)), working(o)) : null,
    el("section", {}, el("h2", { text: "What a score can't tell" }),
      el("p", { class: "lead", text: "A high score doesn't mean every company is affected. I also chose these points myself, and I haven't tested them against real analysts' decisions yet." })),
  ));
}

function actors() {
  const lamp = ref => () => field?.setEntity(ref);
  show(pane(
    el("h1", { text: "Who is behind it" }),
    el("p", { class: "lead", text: "Actors, malware and campaigns named in the reports. Point at one to see its links light up." }),
    store.entities.length ? el("ul", { class: "names" }, ...store.entities.map(e => el("li", {}, el("button", { type: "button", onclick: () => go(`actors/${e.id}`), onpointerenter: lamp(e.id), onpointerleave: lamp(null), onfocus: lamp(e.id), onblur: lamp(null) },
      el("b", { text: e.name }), el("span", {}, `${e.kind.replace("-", " ")}, in ${plural(e.mention_count, "report")}  `, demo(e.is_demo))))))
      : el("p", { class: "empty", text: "No names yet. They appear once a report mentions an actor, malware family or campaign I track." }),
  ));
}

async function actor(id, mine) {
  const e = await api(`/entities/${encodeURIComponent(id)}`);
  if (mine !== token) return;
  field?.setEntity(e.id);
  const facts = [["Kind", e.kind.replace("-", " ")], ["Also called", e.aliases.join(", ") || "no other names stored"], ["In reports", num(e.mention_count)], ["First seen", ago(e.first_seen)], ["Last seen", ago(e.last_seen)]];
  show(pane(
    el("div", {}, el("a", { class: "back", href: "#/actors", text: "All actors" }), el("h1", { text: e.name }), demo(e.is_demo)),
    el("dl", { class: "facts lead" }, ...facts.flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { text: v })])),
    el("section", {}, el("h2", { text: "Linked indicators" }), e.indicators.length ? el("ol", { class: "list" }, ...e.indicators.map(i => row({ id: i.observable_id, confidence: i.confidence, defanged_value: i.defanged_value, type: i.obs_type, is_demo: i.is_demo }))) : el("p", { class: "empty", text: "No link yet. A link needs two independent sources." })),
    e.techniques.length ? el("section", {}, el("h2", { text: "ATT&CK techniques" }), el("ul", { class: "says" }, ...e.techniques.map(t => el("li", {}, el("p", {}, el("b", { text: t.name }), "  ", el("span", { class: "mono soft", text: t.technique_id })), el("small", { text: `${t.tactic.replace(/-/g, " ")}, in ${plural(t.records, "report")}` }))))) : null,
  ));
}

function linksPage() {
  const { nodes, edges } = store.graph;
  const by = new Map(nodes.map(n => [n.id, n]));
  const heads = nodes.filter(n => n.id[0] === "e" && edges.some(e => e.source === n.id));
  show(pane(
    el("h1", { text: "What connects" }),
    el("p", { class: "lead", text: "A line means at least two independent sources named both ends. Thicker lines have more sources. Grey ones have expired." }),
    ...(heads.length ? heads.map(h => el("section", {}, el("h2", {}, el("a", { class: "link", href: `#/actors/${h.ref}`, text: h.label })),
      el("ul", { class: "list" }, ...edges.filter(e => e.source === h.id).map(e => { const n = by.get(e.target); return row({ id: n.ref, confidence: n.confidence, defanged_value: n.label, type: n.kind, is_demo: n.is_demo }); }))))
      : [el("p", { class: "empty", text: "No links yet. They appear once two sources mention the same indicator and the same actor." })]),
  ));
}

const BAD = ["failed", "blocked", "misconfigured"];
// There are nine buoys. Sources that are switched on get one first, and the demo feeds share the last.
function groupSources(sources) {
  const tidy = s => ({
    name: s.source_name, health: s.enabled ? s.health.replace(/_/g, " ") : "off",
    state: !s.enabled ? "off" : BAD.includes(s.health) ? "failing" : "on",
    records: s.records, last: s.last_successful_run, error: s.last_error_message,
  });
  const real = sources.filter(s => !s.is_demo).sort((a, b) => b.enabled - a.enabled || a.source_name.localeCompare(b.source_name)).map(tidy);
  const fake = sources.filter(s => s.is_demo).map(tidy);
  if (!fake.length) return real;
  const state = fake.some(s => s.state === "failing") ? "failing" : fake.some(s => s.state === "on") ? "on" : "off";
  real.splice(BUOYS.length - 1, 0, {
    name: "Synthetic feeds", demo: true, state, health: state === "on" ? "on" : state,
    records: fake.reduce((n, s) => n + s.records, 0), last: fake.map(s => s.last).filter(Boolean).sort().pop(),
  });
  return real;
}
// "Preview a failing source" only changes the picture and the table, and says so on the page.
const shownSources = () => buoys.list.map((s, i) => (buoys.preview && i === previewed() ? { ...s, state: "failing", health: "failing" } : s));
const previewed = () => Math.max(0, buoys.list.slice(0, BUOYS.length).findLastIndex(s => s.state === "on"));

function markSource(i) {
  const at = i >= 0 ? i : buoys.pin;
  view.querySelectorAll(".sources tbody tr").forEach((r, k) => {
    r.classList.toggle("on", k === at);
    r.querySelector("button").setAttribute("aria-pressed", k === buoys.pin);
  });
}
function pinBuoy(i) {
  buoys.pin = i;
  sea?.setPin(i);
  markSource(-1);
}

function sourcesPage() {
  const s = store.summary, list = shownSources();
  const on = list.filter(x => x.state !== "off").length;
  const failing = list.filter(x => x.state === "failing").length;
  const cells = (...c) => el("tr", {}, ...c.map(([v, cls]) => el("td", { class: cls }, v)));
  const head = (...c) => el("thead", {}, el("tr", {}, ...c.map(([v, cls]) => el("th", { class: cls, text: v }))));
  const rows = list.map((x, i) => {
    const tr = cells(
      [el("button", { type: "button", "aria-pressed": buoys.pin === i }, el("i"), el("span", {}, x.name, " ", demo(x.demo), x.error ? el("small", { text: x.error }) : null))],
      [x.health], [num(x.records), "num"], [time(x.last)],
    );
    tr.dataset.state = x.state;
    const hover = k => () => { if (i < BUOYS.length) sea?.setHover(k); markSource(k); };
    tr.addEventListener("pointerenter", e => { if (e.pointerType === "mouse") hover(i)(); });
    tr.addEventListener("pointerleave", hover(-1));
    tr.addEventListener("click", () => pinBuoy(buoys.pin === i ? -1 : i));
    return tr;
  });
  const sweep = el("button", { class: "pick", type: "button", onclick: () => { buoys.sweeping = !buoys.sweeping; sea.setSweeping(buoys.sweeping); sweep.textContent = buoys.sweeping ? "Pause the sweep" : "Start the sweep"; }, text: buoys.sweeping ? "Pause the sweep" : "Start the sweep" });
  const preview = el("button", {
    class: "pick alarm", type: "button", "aria-pressed": buoys.preview, text: buoys.preview ? "Stop the preview" : "Preview a failing source",
    onclick: () => {
      buoys.preview = !buoys.preview;
      sea.setStates(shownSources().map(x => x.state));
      sourcesPage();
      pinBuoy(buoys.preview ? previewed() : -1);
      view.querySelector(".alarm").focus({ preventScroll: true });
    },
  });
  show(pane(
    el("h1", { text: `${plural(on, "source")} switched on, ${failing ? num(failing) : "none"} failing` }),
    el("p", { class: "lead", text: buoys.preview ? "Preview only. This shows how a failing source would look; nothing is really failing." : "Each buoy is one source. Move over the water to steer the lamp, or pick a source to find its buoy." }),
    el("table", { class: "sources" }, head(["Source"], ["State"], ["Reports", "num"], ["Last success"]), el("tbody", {}, ...rows)),
    list.length > BUOYS.length ? el("p", { class: "hint", text: `Only the first ${BUOYS.length} have a buoy.` }) : null,
    sea ? el("div", { class: "picks" }, matchMedia("(prefers-reduced-motion: reduce)").matches ? null : sweep, preview) : null,
    el("section", {}, el("h2", { text: "Recent runs" }), s.recent_runs.length ? el("table", {}, head(["Source"], ["Result"], ["New", "num"], ["When"]), el("tbody", {}, ...s.recent_runs.slice(0, 12).map(r => cells([r.source_name], [r.status.replace(/_/g, " ")], [num(r.new), "num"], [time(r.started_at)])))) : el("p", { class: "empty", text: "No collector has run yet." })),
    s.recent_errors.length ? el("section", {}, el("h2", { text: "Recent errors" }), el("ul", { class: "says" }, ...s.recent_errors.map(e => el("li", {}, el("p", { text: e.message }), el("small", {}, `${e.source_name}, `, time(e.occurred_at)))))) : null,
  ));
  markSource(-1);
}

// ---------- routing ----------
const PAGES = ["overview", "indicators", "collectors", "scoring", ...(PUBLIC ? [] : ["actors", "graph"])];
function route() {
  const [name, arg] = (location.hash.replace(/^#\/?/, "") || "overview").split("/");
  return { name: PAGES.includes(name) ? name : "overview", arg };
}
function notice(text) { $("notice").hidden = !text; $("notice").textContent = text || ""; }

async function render() {
  const mine = ++token;
  const { name, arg } = route();
  for (const a of document.querySelectorAll("#nav a")) a.dataset.view === name ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
  const open = name === "indicators" && arg ? (PUBLIC ? store.items.find(o => o.value === arg)?.id ?? null : Number(arg)) : name === "scoring" ? exampleOf()?.id ?? null : null;
  const onSea = name === "overview" || name === "collectors";
  document.body.dataset.scene = onSea ? "sea" : "field";
  document.body.dataset.page = name;
  sea?.setActive(onSea);
  field?.setActive(!onSea);
  if (!onSea || (name === "overview" && buoys.pin >= 0)) { buoys.preview = false; pinBuoy(-1); }
  field?.setView(name, open);
  field?.labelEntities(name === "graph" || name === "actors");
  if (name !== "indicators" || arg) field?.setMatch(null);
  if (name !== "actors" || !arg) field?.setEntity(null);
  try {
    if (name === "overview") watch();
    else if (name === "indicators") await (arg ? (PUBLIC ? cvePage : indicator)(arg, mine) : indicators(mine));
    else if (name === "actors") await (arg ? actor(arg, mine) : actors());
    else if (name === "graph") linksPage();
    else if (name === "scoring") await scoring(mine);
    else sourcesPage();
    if (mine === token) notice("");
  } catch (error) {
    if (mine !== token) return;
    if (error.status === 404) {
      notice("");
      show(pane(el("h1", { text: "Not here" }), el("p", { class: "lead", text: "That item does not exist, or it was removed." }), el("p", { class: "lead" }, el("a", { class: "link", href: `#/${name}`, text: "Back to the list" }))));
    } else notice(`Could not load this: ${error.message}. Trying again shortly.`);
  }
}

async function refresh() {
  if (document.hidden) return;
  try {
    const before = JSON.stringify([store.summary?.recent_runs, store.records.map(r => r.event_id), store.key]);
    await load();
    // Leave the page alone unless something actually changed, so reading is never interrupted.
    if (before !== JSON.stringify([store.summary.recent_runs, store.records.map(r => r.event_id), store.key]) || !$("notice").hidden) await render();
  } catch (error) {
    notice(`Lost contact with the API: ${error.message}. Trying again shortly.`);
  }
}

$("find").addEventListener("submit", e => { e.preventDefault(); search(true); });
let typing = 0;
$("q").addEventListener("input", () => { clearTimeout(typing); typing = setTimeout(() => search(false), 220); });
function search(now) {
  clearTimeout(typing);
  filter.q = $("q").value.trim();
  if (now && PUBLIC && askedCve()) go(`indicators/${askedCve()}`);
  else if (route().name === "indicators" && !route().arg) render();
  else if (filter.q) go("indicators");
}
addEventListener("keydown", e => {
  const inField = e.target instanceof HTMLInputElement;
  if (e.key === "/" && !inField) { e.preventDefault(); $("q").focus(); }
  if (e.key === "Escape") {
    if (inField) e.target.blur();
    else if (route().arg) go(route().name);
    else if (buoys.pin >= 0) pinBuoy(-1);
  }
});
addEventListener("hashchange", () => {
  if (route().name !== "indicators") { filter.q = filter.type = ""; filter.first = false; $("q").value = ""; }
  render();
});

function markRow(id) {
  for (const r of view.querySelectorAll(".row.on")) r.classList.remove("on");
  if (id !== null) view.querySelector(`.row[data-id="${Number(id)}"]`)?.classList.add("on");
}

async function start() {
  await Promise.race([document.fonts.load("600 76px Archivo"), new Promise(r => setTimeout(r, 1500))]).catch(() => {});
  try {
    field = createScene($("field"), $("labels"), { onPick: id => go(`indicators/${PUBLIC ? store.items.find(o => o.id === id)?.value : id}`), onHover: markRow });
  } catch {
    document.documentElement.classList.add("nofield"); // no WebGL: every page still works as text
  }
  const noSea = () => { document.documentElement.classList.add("nosea"); sea = null; }; // the still picture stays
  try {
    sea = createLighthouse($("sea"), $("tag"), {
      describe: i => { const s = shownSources()[i]; return { title: s.name, text: `${s.demo ? "DEMO DATA, " : ""}${s.health}, ${plural(s.records, "report")}${s.last ? `, last success ${ago(s.last)}` : ""}` }; },
      onHover: markSource,
      onPick: i => {
        if (route().name === "overview") { if (i >= 0) { go("collectors"); setTimeout(() => pinBuoy(i)); } }
        else if (i >= 0 || buoys.pin >= 0) pinBuoy(buoys.pin === i ? -1 : i);
      },
      onFail: noSea,
    });
  } catch { noSea(); }
  await refresh();
  if (PUBLIC) {
    const fresh = () => { $("fresh").textContent = `Updated ${ago(store.summary?.generated_at)}.`; };
    fresh();
    setInterval(fresh, 60_000);
    // Taking a while or failing is fine here: the page already shows the last saved data.
    (await import("./site-data.js")).newer().then(async yes => { if (yes) { await refresh(); fresh(); } }).catch(() => {});
  } else setInterval(refresh, REFRESH_MS);
}
start();
