// Stands in for the API on my public site. The page opens with the data saved when the site was
// built, then asks /api/live for newer data. The normal dashboard never loads this file.
let saved = null;

async function load(url) {
  const r = await fetch(url);
  if (!r.ok) throw Object.assign(new Error(`the server answered ${r.status}`), { status: r.status });
  return r.json();
}

// Returns true when newer data came in. If the feeds are down, the saved data simply stays.
export async function newer() {
  const [old, now] = await Promise.all([saved, load("/api/live")]);
  if (old && now.summary.generated_at <= old.summary.generated_at) return false;
  saved = Promise.resolve(now);
  return true;
}

// Everything about one CVE, listed here or not. Kept, so going back to it is instant.
const looked = new Map();
export function cveDetails(cve) {
  if (!looked.has(cve)) {
    const ask = load(`/api/cve?id=${cve}`);
    looked.set(cve, ask);
    ask.catch(() => looked.delete(cve));
  }
  return looked.get(cve);
}

export async function siteApi(path) {
  saved ??= load("/static/site-data.json");
  let data;
  try { data = await saved; } catch (error) { saved = null; throw error; }

  const { pathname, searchParams: ask } = new URL(path, location.origin);
  const [, name, id] = pathname.split("/");
  const missing = () => Object.assign(new Error("not found"), { status: 404 });
  if (id) {
    const found = data[name === "entities" ? "entity" : "observable"];
    if (!Object.hasOwn(found, id)) throw missing();
    return found[id];
  }
  if (name === "observables") {
    const q = (ask.get("q") || "").toLowerCase(), type = ask.get("type");
    const from = Number(ask.get("offset") || 0), limit = Number(ask.get("limit") || 25);
    const items = data.observables.items.filter(o => (!type || o.type === type) && (!q || `${o.value} ${o.name || ""}`.toLowerCase().includes(q)));
    return { ...data.observables, items: items.slice(from, from + limit), total: items.length };
  }
  if (!Object.hasOwn(data, name)) throw missing();
  return data[name];
}
