# Module 6: dashboard

## What I built
A read-only 3D page. Every indicator is a slab standing in a dark field, and a lamp in the middle sweeps over them. The taller the slab, the higher its confidence score, and a red top means 75 or more. It has no login and no API-key box. It runs in its own small nginx container on `127.0.0.1:8090`.

There are five pages, and the camera moves between them instead of the scene reloading:

- **Watch:** how many indicators there are, the strongest five, and the latest reports.
- **Indicators:** the full list with search and type filters. Filtering lowers every slab that doesn't match. Opening one splits its slab into the parts of its score, so I can see where the number came from.
- **Actors:** actors, malware and campaigns. Pointing at one lights up its links.
- **Links:** what connects to what.
- **Sources:** collector health, recent runs and errors. Each small light around the edge is one source.

My first version was a normal dark dashboard with cards in a row. It worked, but it looked like every other dashboard, so I threw the look away and kept the data.

## How it works
- The page is plain JavaScript (hash routes like `#/indicators/12`), no framework. `app.js` does the pages, `scene.js` does the 3D.
- The 3D uses three.js 0.188.0. I bundled only the parts I use into `vendor/three.min.js` and serve it myself, along with the two fonts (Archivo and Spline Sans Mono). Nothing loads from another site, so the CSP stays strict. Their licences are next to the files.
- It only calls `GET /dashboard-api/...`. Those routes return counts, scores, evidence and links, and nothing that can change data.
- All text from the API goes in with `textContent`. There is no `innerHTML` and no `eval`, and a test fails if one shows up. The CSP also blocks inline scripts.
- Everything from a demo source shows a yellow **DEMO DATA** badge.
- A link is only drawn when two independent sources agreed on it (that is the Module 3 rule). Thicker line = more sources, grey = expired.
- The slabs are drawn with instancing, so a few hundred of them is one draw call. The scene shows the 400 highest scores and says so when there are more.
- If the browser has no WebGL, every page still works as text. If the system asks for reduced motion, nothing moves on its own.
- `/` jumps to the search box and Escape closes an open indicator.

## Why a separate nginx container
I wanted the page on its own port and I didn't want to expose the whole API. nginx forwards only `GET /dashboard-api/`, strips any auth header, and 404s everything else. It runs as non-root with a read-only filesystem and all capabilities dropped.

## Trade-offs
- No login is fine for `127.0.0.1`. Before putting this on a network I'd set `NW_DASHBOARD_OPEN_READ=false` and put real authentication in front.
- 3D costs more than a flat page: about 590 KB of JavaScript before gzip, and the GPU is busy while the tab is open. It stops drawing when the tab is hidden.
- With only a few actors the floating markers are easy to read. With dozens they would overlap, so the text list next to the scene is what I rely on for exact values.
- Polling every 15 s is simpler than websockets and good enough here.
- The nginx image is built, scanned and started in GitHub Actions on every push.

## What I'd improve
Server-sent events for the live feed, better spacing for the actor markers, and testing it on a range of real phones. I've only checked the phone layout in an emulated browser.
