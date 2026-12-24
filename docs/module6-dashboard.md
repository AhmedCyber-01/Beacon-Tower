# Module 6: dashboard

## What I built
A read-only 3D page built around a lighthouse, because the project is called Beacon-Tower. It has no login and no API-key box. It runs in its own small nginx container on `127.0.0.1:8090`.

There are two scenes:

- **The lighthouse at sea** is behind Watch and Sources. Each buoy in the water is one source: lit means it is on, dark means off, pulsing red means failing. The lamp sweeps on its own and follows the pointer over the water. Picking a buoy or a table row moves the view toward it.
- **The slab field** is behind Indicators, Actors, Links and Scoring. Every indicator is a slab around the same lighthouse, modelled so the camera can go round it. The taller the slab, the higher its confidence score, and a red top means 75 or more.

The six pages:

- **Watch:** how many indicators there are, what to look at first, and the latest reports.
- **Indicators:** the full list with search and type filters. Filtering lowers every slab that doesn't match. Opening one splits its slab into the parts of its score, so I can see where the number came from.
- **Actors:** actors, malware and campaigns. Pointing at one lights up its links.
- **Links:** what connects to what.
- **Sources:** collector health, recent runs and errors. "Preview a failing source" only changes how the page looks, and the page says so while it is on.
- **Scoring:** how I get to a score out of 100, with a real one worked through.

"Look at first" used to mean any score of 75 or more. On real data that was 201 out of 280, which isn't a short list. Now it means CVEs that attackers already use and that CISA listed in the last 14 days.

My first version was a normal dark dashboard with cards in a row. It worked, but it looked like every other dashboard, so I threw the look away and kept the data.

## How it works
- The page is plain JavaScript (hash routes like `#/indicators/12`), no framework. `app.js` does the pages, `lighthouse.js` does the sea and `scene.js` does the slab field.
- The sea scene is a set of finished layers that I render once in Blender: sky, an 8 second loop of moving water, the island with the tower, the buoys, their lights, and 96 positions of the lamp's beam (`lighthouse/`). The page only stacks and plays them. The camera can push in, but it can't go round the back, which is why the slab field has its own modelled tower.
- My first version lit the scene live with a shader. It looked fine on a graphics card, but I run this in a Kali virtual machine without one. There it dropped to about 2 frames a second and lowered its own resolution until the tower was a blur. Playing finished layers fixed both.
- The scripts that build and render the lighthouse are in `tools/lighthouse/`. They need `pip install bpy OpenEXR pillow` and ffmpeg.
- There are nine buoys. Sources that are switched on get one first, and all demo feeds share one, labelled DEMO DATA.
- Only the scene on screen is drawn. When the browser has no graphics card, the slab field draws fewer pixels while something moves, then one sharp picture, and then nothing until something changes again.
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
- It costs more than a flat page: about 600 KB of JavaScript before gzip, plus about 3.6 MB of images and video for the lighthouse. It stops when the tab is hidden.
- With only a few actors the floating markers are easy to read. With dozens they would overlap, so the text list next to the scene is what I rely on for exact values.
- Polling every 15 s is simpler than websockets and good enough here.
- The nginx image is built, scanned and started in GitHub Actions on every push.

## What I'd improve
Server-sent events for the live feed, better spacing for the actor markers, and testing it on a range of real phones. I've only checked the phone layout in an emulated browser.

## My public site on Vercel
It's live at https://beacon-tower-lac.vercel.app. The full project can't run there, because it needs Postgres, Redis and workers that stay on all the time. So the public site runs a small part of it on real data:

- `backend/public_site.py` runs my normal collectors, extraction and scoring on a throwaway SQLite file and saves the dashboard's answers as one JSON file. It uses four feeds that need no key: CISA KEV, CISA ICS advisories, CISA advisories and the SANS Internet Storm Center.
- `deploy/vercel/build.sh` does that when the site is built, so the page opens straight away with real data. If every feed is down the build fails on purpose, and the last working site stays up.
- `api/cve.py` looks up one CVE for its details page: the official CVE record, CISA's exploited list and EPSS. It works for any CVE number, even one that isn't in my list. The number is the only input, and it has to match an exact pattern.
- `api/live.py` does the same on request, so the page can swap in newer data. Vercel keeps the answer for an hour, so the feeds aren't hit once per visitor.
- I count visits with Vercel Web Analytics. The build adds its script to the public page only, so the dashboard I run in Docker has no visitor tracking.

Each CVE page starts with one line on how urgent it is. My rule is simple: on CISA's exploited list means fix it first. An EPSS chance of 10% or more, or a critical severity, means fix it soon. Everything else can wait for the normal updates. If one source doesn't answer, the page says I couldn't check it.

What it leaves out:

- **My keys.** Nothing on the public site has one. OTX and URLhaus only run on my own machine.
- **Everything except CVEs.** It used to show IP addresses and file hashes too, but there were only 16 of them next to 264 CVEs. The full project still tracks them, along with links, domains and actors.
- **Links to other references.** A CVE page only links to the maker's advisory and the official pages, because other references can lead to working exploits.
- **Older reports.** It only pulls indicators from the 250 newest reports, to keep it quick.
- **History.** It starts from scratch each time, so it can't show how something changed. A feed that fails shows as failing.
