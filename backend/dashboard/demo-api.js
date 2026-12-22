// Stands in for the API on the public demo site. It reads one saved file of DEMO DATA and does the
// same filtering and paging the real API does. The normal dashboard never loads this.
let saved = null;

export async function demoApi(path) {
  saved ??= fetch("/static/demo-data.json").then(r => {
    if (!r.ok) throw new Error(`the server answered ${r.status}`);
    return r.json();
  });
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
    const items = data.observables.items.filter(o => (!type || o.type === type) && (!q || o.value.toLowerCase().includes(q)));
    return { ...data.observables, items: items.slice(from, from + limit), total: items.length };
  }
  if (!Object.hasOwn(data, name)) throw missing();
  return data[name];
}
