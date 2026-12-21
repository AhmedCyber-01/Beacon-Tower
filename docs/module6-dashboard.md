# Module 6: dashboard

## What I built
A read-only web page in dark crimson with a live feed, an indicator list with a detail page for each one, actor / malware / campaign pages, a graph, and a collector health page. It has no login and no API-key box. It runs in its own small nginx container on `127.0.0.1:8090`.

## How it works
- The page is plain JavaScript (hash routes like `#/indicators/12`), no framework and no build step.
- It only calls `GET /dashboard-api/...`. Those routes return counts, scores, evidence and links, and nothing that can change data.
- All text from the API goes in with `textContent`. There is no `innerHTML` and no `eval`, and a test fails if one shows up. The CSP also blocks inline scripts.
- Everything from a demo source shows a yellow **DEMO DATA** badge.
- The graph only draws a link when two independent sources agreed on it (that is the Module 3 rule). Thicker line = more sources, dashed = expired.

## Why a separate nginx container
I wanted the page on its own port and I didn't want to expose the whole API. nginx forwards only `GET /dashboard-api/`, strips any auth header, and 404s everything else. It runs as non-root with a read-only filesystem and all capabilities dropped.

## Trade-offs
- No login is fine for `127.0.0.1`. Before putting this on a network I'd set `NW_DASHBOARD_OPEN_READ=false` and put real authentication in front.
- The graph layout is a simple ring layout I wrote myself. It is readable for ~12 entities but would need a force layout for more.
- Polling every 15 s is simpler than websockets and good enough here.
- I haven't built or run the nginx image in my sandbox (no Docker daemon there), so the first `docker compose up --build dashboard` on my laptop is the real test.

## What I'd improve
Server-sent events for the live feed, a proper force-directed graph, and keyboard navigation for the graph nodes.
