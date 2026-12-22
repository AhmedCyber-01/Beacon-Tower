# Beacon-Tower

Beacon-Tower is an open-source threat intelligence platform I'm building. It starts with a collection layer. It pulls public threat intelligence from a set of
sources, cleans it up into one schema, removes duplicates, keeps track of how dependable each
source has been, and shows all of that on a dashboard that reads straight from the database.

It used to be called something else, which is why my settings still start with `NW_`. I kept that prefix so an existing `.env` file keeps working.

I tried to be honest about what is tested and what isn't, so please read "What I verified" below.

## Roadmap

- [x] Module 1: collection engine (sources, dedup, source reliability)
- [x] Module 2: indicator extraction and enrichment, STIX export
- [x] Module 3: correlation, confidence scoring, ATT&CK mapping
- [x] Module 4: optional AI summaries (local Ollama by default)
- [x] Module 5: watchlists, alerts, TAXII, MISP / Splunk push
- [x] Module 6: read-only dashboard on its own port
- [x] Prometheus + Grafana monitoring
- [x] Helm chart (kind / k3d), with network policies and pod hardening
- [x] CI/CD: tests, Trivy, chart check, ghcr.io images, kind smoke test
- [x] Terraform for a k3s node on AWS (validated, never applied)
- [x] Self-hosted LLM in Compose and in Helm
- [ ] Run it on my own machine and add the Grafana, Actions and pods screenshots (`docs/screenshots/`)
- [ ] Real authentication in front of the dashboard before exposing it beyond localhost

## Architecture

```mermaid
flowchart LR
  subgraph Sources
    S1[CISA KEV / RSS / OTX / URLhaus / MISP / Telegram]
  end
  S1 --> W[Celery worker]
  BT[Celery beat] --> R[(Redis)]
  W <--> R
  W --> PG[(PostgreSQL)]
  W -->|alerts| CH[Slack / Discord / Telegram / email / Splunk]
  API[FastAPI API] <--> PG
  API --> OL[Ollama, optional]
  DASH[nginx dashboard :8090] -->|GET /dashboard-api| API
  PROM[Prometheus] -->|/metrics| API
  PROM --> CE[celery-exporter] --> R
  GR[Grafana] --> PROM
```

Deployment options: Docker Compose (default), Helm on kind/k3d/k3s, or Terraform for an AWS k3s node. Each has its own section below.

## What's in it

| Area | Where |
|---|---|
| Source config records (name, type, base_url, enabled, polling_interval, authentication_method, last_successful_run, reliability_rating) | `backend/database/models.py` (`Source`) |
| Collectors: MISP, OTX, URLhaus, Telegram Bot API, ransomware.live | `backend/collectors/api_collector.py` |
| Collectors: CISA KEV + CISA CSAF advisories | `backend/collectors/advisory_collector.py` |
| Collectors: RSS/Atom feeds + public web pages (robots.txt honoured) | `backend/collectors/rss_collector.py` |
| Tor onion collector + isolated gateway | `backend/collectors/onion_collector.py`, `onion_gateway.py` |
| Safe HTTP client (allowlist, SSRF checks, size/time limits) | `backend/security/` |
| Normalisation, validation, dedup, reliability | `backend/processors/` |
| Celery app, tasks, Redis locks | `backend/scheduler/` |
| Run-one-job logic, source service, dashboard stats | `backend/services/` |
| REST API | `backend/api/`, `backend/main.py` |
| Dashboard (plain JS and three.js, no framework) | `backend/dashboard/` |
| Tests | `backend/tests/` |
| Docker | `Dockerfile`, `docker-compose.yml`, `docker/tor/` |
| Synthetic sample records | `data/sample_intelligence.json` |
| Helper scripts | `scripts/` |

## Run it in VS Code (no Docker)

You need Python 3.12+ (I used 3.13). Redis is only needed for Celery workers; the tests and demo
scripts do not need it.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate      macOS/Linux: source .venv/bin/activate
pip install -r requirements-dev.txt
pytest                      # 189 pass; 1 live test is skipped unless NW_LIVE_TESTS=1
```

Start the API and dashboard (SQLite file database, created automatically):

```bash
cp .env.example .env        # then set NW_ADMIN_API_KEY and NW_READ_API_KEY to long random strings
uvicorn backend.main:create_app --factory --reload
```

Open http://127.0.0.1:8000/dashboard. It loads straight away, with no login and no key. I gave it two read-only endpoints under `/dashboard-api` that return only counts, source health and plain-text records. Everything else, and every write, still needs an API key under `/api/v1`. If I ever expose the API beyond my own machine I set `NW_DASHBOARD_OPEN_READ=false`. API docs are at `/docs`.
The default sources (CISA KEV, CISA advisories RSS, CISA ICS CSAF, SANS ISC) are seeded on first start.
Sources that need a key (URLhaus, OTX) or a terms review (ransomware.live) start disabled.

Load the synthetic sample data so the dashboard has something to show:

```bash
python -m scripts.load_samples
```

### Running real collection with Celery

You need a Redis server (Docker, WSL, or a Linux/macOS install). Set `NW_REDIS_URL` in `.env`, then in two terminals:

```bash
celery -A backend.scheduler.celery_app worker -Q collect,maintenance --loglevel=info
celery -A backend.scheduler.celery_app beat --loglevel=info
```

On Windows add `--pool=solo` to the worker command. Beat checks every minute which enabled
sources are due. To collect from one source right away I call `POST /api/v1/sources/{id}/collect` with the admin key (the dashboard is read-only now).

### Prove the acceptance criteria on real data

```bash
python -m scripts.acceptance_demo    # 3 integrations, schema, dedup, attribution, outage + retry, stats
python -m scripts.live_check         # tries every public source you can reach
```

## Module 2: normalisation and enrichment

This turns the text Module 1 collects into indicators I can actually use. It finds IPs,
domains, URLs, hashes, emails, CVE IDs and BTC wallets, refangs `hxxp` and `[.]`, throws out
the obvious false positives, deduplicates across sources (first seen, last seen, how many
sources), optionally enriches them, and exports STIX 2.1. Design notes and what I would
improve are in [docs/module2-pipeline.md](docs/module2-pipeline.md).

```mermaid
flowchart LR
    C[Collectors<br/>Module 1] --> R[(intelligence_records)]
    R -->|extract_pending<br/>every 60s| X[IOC extractor<br/>+ false-positive filters]
    X --> O[(observables<br/>+ sightings)]
    X --> E[(entities<br/>malware, actors)]
    O -->|enrich_pending<br/>every 120s| P[Providers<br/>KEV, GeoIP, EPSS, NVD,<br/>AbuseIPDB, VirusTotal, RDAP]
    P --> N[(enrichments)]
    Redis[(Redis<br/>rate limits, cooldowns)] -.-> P
    O --> S[STIX 2.1 bundle]
    N --> S
    E --> S
    S --> A[/api/v1/stix/bundle/]
```

Enrichment is optional. Anything that sends an indicator to a third party stays off until
I set `NW_ENRICH_EXTERNAL=true`, and the keyed providers (VirusTotal, AbuseIPDB) also need
their key. `GET /api/v1/enrichment/providers` shows what is on and why anything is off.

### Run it

```bash
pip install -r requirements-dev.txt
alembic upgrade head                      # or let the API container do it on start
python -m scripts.load_samples            # DEMO DATA, clearly labelled
python -m scripts.load_demo_iocs          # DEMO DATA with indicators in it
uvicorn backend.main:create_app --factory --port 8001
```

With Docker, `docker compose up -d --build` does the migration and starts the worker with
the new `process` and `enrich` queues. Extraction runs on the beat schedule, or I can call
`POST /api/v1/pipeline/run` with the admin key.

New endpoints (all need an API key, header `X-API-Key`):

| Endpoint | What it returns |
|---|---|
| `GET /api/v1/observables` | indicators, filter by `type`, `q`, `min_sources`, `include_demo` |
| `GET /api/v1/observables/{id}` | sources, sightings with evidence snippets, enrichment |
| `GET /api/v1/entities` | malware families and threat actors found in text |
| `GET /api/v1/enrichment/providers` | which providers are on, and why any are off |
| `GET /api/v1/stix/bundle` | STIX 2.1 bundle (demo data excluded unless `include_demo=true`) |
| `POST /api/v1/pipeline/run` | queue extraction and enrichment now (admin) |
| `GET /metrics` | Prometheus metrics (no key, keep it on localhost) |

### Test it

```bash
pytest --cov=backend      # 275 tests, no network calls
ruff check . && black --check . && mypy backend scripts
```

Every log line is JSON with a correlation id (send `X-Request-ID` to choose it).

## Module 3: correlation and risk scoring

This gives every indicator a 0 to 100 confidence score and keeps the working for it. The score
comes from how reliable the sources are (Admiralty letters A to F), how many independent sources
reported it, how recently, and what enrichment said, with CVEs getting a bonus for CISA KEV and
EPSS. Scores decay with a half-life per indicator type. Indicators are linked to malware, actors,
campaigns and CVEs only when two independent sources agree, and records are mapped to MITRE ATT&CK
techniques with the matching text stored as evidence. Design notes and limits are in
[docs/module3-scoring.md](docs/module3-scoring.md).

```mermaid
flowchart LR
    R[(intelligence_records)] -->|attack_revision| T[ATT&CK mapper<br/>id or phrase match]
    T --> M[(attack_mappings<br/>with snippets)]
    O[(observables<br/>+ sightings)] --> L[Correlator<br/>2+ independent sources]
    EN[(entities)] --> L
    L --> K[(entity_links<br/>valid_from / valid_to)]
    O --> SC[Scoring engine<br/>reliability, corroboration,<br/>recency, enrichment]
    G[Source grades A-F] --> SC
    N[(enrichments<br/>KEV, EPSS, AbuseIPDB, VT)] --> SC
    SC --> B[(score_breakdowns)]
    SC --> O
    B --> API[/api/v1/observables/id/score/]
```

New endpoints:

| Endpoint | What it returns |
|---|---|
| `GET /api/v1/observables/{id}/score` | the score, each part with weight and points, and history |
| `GET /api/v1/observables/{id}/links` | linked malware, actors, campaigns and CVEs, with evidence |
| `GET /api/v1/observables/{id}/attack` | ATT&CK techniques with the snippet that supports each |
| `GET /api/v1/attack/techniques` | techniques seen, with record counts |
| `GET /api/v1/entities/{id}` | one actor, family or campaign with its linked indicators |
| `GET /api/v1/source-grades`, `PUT /api/v1/sources/{id}/grade` | read or set the A to F letter (admin to set) |
| `GET /api/v1/observables?sort=confidence&min_confidence=60` | the list, ranked by score |

Settings (all optional): `NW_DECAY_HALF_LIFE_DAYS` (JSON), `NW_SCORE_WEIGHTS` (JSON),
`NW_CORRELATION_MIN_SOURCES`, `NW_LINK_EXPIRY_DAYS`, `NW_RESCORE_INTERVAL_SECONDS`.

```bash
alembic upgrade head
python -m scripts.load_demo_iocs          # DEMO DATA
curl -s -H "X-API-Key: $NW_READ_API_KEY" "http://127.0.0.1:8001/api/v1/observables?sort=confidence" | python -m json.tool | head -30
```

## Module 4: AI analysis (optional)

An optional layer that asks a model to summarise a collected report or suggest ATT&CK techniques.
It works with Ollama (local, nothing leaves my machine), Claude or OpenAI behind one small
interface. The report is treated as hostile text: wrapped in random markers, labelled as data,
and the reply must be valid JSON that passes a schema before anything is stored. Technique
suggestions are kept only if the quoted evidence really appears in the report. If the model is
off, down or answers badly, the endpoint returns a plain extract with `degraded: true`. Design
notes and limits are in [docs/module4-ai.md](docs/module4-ai.md).

```mermaid
flowchart LR
    REC[(intelligence_records)] --> P[Prompt builder<br/>random markers,<br/>text is data]
    P --> LLM{{Provider}}
    LLM -->|local| OL[Ollama<br/>internal network]
    LLM -.->|only if allowed| EXT[Claude / OpenAI]
    OL --> V[Parse JSON<br/>+ schema check<br/>+ evidence check]
    EXT --> V
    V -->|ok| DB[(ai_analyses<br/>model, tokens, latency,<br/>input hash)]
    V -->|invalid / error / off| FB[Extractive fallback<br/>degraded: true]
    FB --> DB
    DB --> API[/POST /api/v1/records/id/summary/]
```

Run it with the local model (the first start downloads about 1.3 GB):

```bash
# in .env: NW_LLM_PROVIDER=ollama   (NW_LLM_MODEL defaults to llama3.2:1b)
docker compose --profile llm up -d --build
curl -s -X POST -H "X-API-Key: $NW_ADMIN_API_KEY" \
  http://127.0.0.1:8001/api/v1/records/<event_id>/summary | python -m json.tool
```

| Endpoint | What it does |
|---|---|
| `POST /api/v1/records/{event_id}/summary` | summary of one record (admin key; `?refresh=true` forces a new call) |
| `POST /api/v1/records/{event_id}/attack-suggestions` | verified technique suggestions, not applied automatically |
| `GET /api/v1/records/{event_id}/analyses` | every attempt, with model, tokens and latency |
| `GET /api/v1/ai/status` | whether a model is on, and why not |

## Module 5: watchlists, alerts and integrations

I can list the things I care about (an indicator, a domain, an IP range, or a malware family or
actor) and get told once when something matching shows up with enough confidence. Alerts go to
Slack, Discord, Telegram, email and Splunk, are de-duplicated and throttled, and retried when a
channel fails. Indicators also leave through CSV/JSON export, a read-only TAXII 2.1 server and a
MISP push that is a dry run unless I confirm it. Design notes are in
[docs/module5-alerting.md](docs/module5-alerting.md).

```mermaid
flowchart LR
    O[(observables<br/>+ scores)] --> M[Watchlist matcher<br/>value, domain, CIDR, entity]
    W[(watchlists)] --> M
    M --> A[(alerts<br/>one per pair)]
    A --> D[(alert_deliveries<br/>throttle + retry)]
    D --> S[Slack]
    D --> DC[Discord]
    D --> T[Telegram]
    D --> E[Email]
    D --> SP[Splunk HEC]
    O --> X[CSV / JSON export]
    O --> TX[TAXII 2.1 server]
    O -->|dry run by default| MP[MISP push]
```

```bash
# a watchlist that alerts Slack for anything on my domain with confidence 50+
curl -s -X POST http://127.0.0.1:8001/api/v1/watchlists -H "X-API-Key: $NW_ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name":"my domain","min_confidence":50,"channels":["slack"],"entries":[{"match_type":"domain","value":"example.com"}]}'
curl -s -X POST -H "X-API-Key: $NW_ADMIN_API_KEY" http://127.0.0.1:8001/api/v1/integrations/test/slack
curl -s -H "X-API-Key: $NW_READ_API_KEY" "http://127.0.0.1:8001/api/v1/export/observables?format=csv" -o indicators.csv
```

| Endpoint | What it does |
|---|---|
| `GET/POST /api/v1/watchlists`, `PUT/DELETE /watchlists/{id}` | manage watchlists (admin to change) |
| `GET /api/v1/alerts`, `/alerts/{id}` | alerts and their delivery status |
| `POST /api/v1/alerts/evaluate` | match and deliver now (admin) |
| `GET /api/v1/integrations/status`, `/runs` | which channels are set up, and recent pushes |
| `POST /api/v1/integrations/test/{channel}` | send one labelled test message (admin) |
| `GET /api/v1/export/observables` | CSV or JSON, demo data excluded unless asked |
| `GET /taxii2/` | TAXII 2.1 discovery, collections and objects |
| `POST /api/v1/integrations/misp/push` | dry run, or `confirm=true` to push (admin) |
| `POST /api/v1/integrations/splunk/push` | send current indicators to HEC (admin) |

## Docker

```bash
cp .env.example .env     # fill in POSTGRES_PASSWORD, REDIS_PASSWORD and the API keys
docker compose up -d --build
docker compose --profile onion up -d    # optional: Tor path
```

Dashboard: http://127.0.0.1:8000/dashboard. The compose file runs Postgres, Redis, the API, a worker
and beat. The `backend` network is internal (no internet); only the worker can reach out.
Only the worker is given the source credentials (OTX, URLhaus, MISP, Telegram). The API, beat and onion worker never receive them. I used to hand them to every service and fixed that.

## Credentials

Secrets only come from environment variables, never from the database or the API:

| Variable | For |
|---|---|
| `NW_CRED_URLHAUS_AUTH_KEY` | abuse.ch URLhaus (free key from abuse.ch) |
| `NW_CRED_OTX_API_KEY` | AlienVault OTX |
| `NW_CRED_MISP_API_KEY` + `NW_MISP_HOSTS` | your MISP instance |
| `NW_CRED_TELEGRAM_BOT_TOKEN` | a bot that your channel owners added to their channel |

Each credential is only ever sent to the host listed for it (`NW_OTX_HOSTS`, `NW_URLHAUS_HOSTS`, ...).

Enable a source with the API, for example:

```bash
curl -X PATCH http://127.0.0.1:8000/api/v1/sources/6 -H "X-API-Key: $NW_ADMIN_API_KEY" \
     -H "Content-Type: application/json" -d '{"enabled": true}'
```

## API (all under `/api/v1`, header `X-API-Key`)

| Method | Path | Role |
|---|---|---|
| GET | `/sources`, `/sources/{id}`, `/source-types` | reader |
| POST / PATCH | `/sources`, `/sources/{id}` | admin |
| POST | `/sources/{id}/collect` | admin |
| GET | `/sources/{id}/reliability` | reader |
| GET | `/records`, `/records/{id}` (with attribution) | reader |
| GET | `/records/{id}/raw` (download only) | admin |
| POST | `/records/{id}/reviews` (analyst verdict) | admin |
| GET | `/runs`, `/errors`, `/dashboard/summary` | reader |

## How the main pieces behave

**Safety.** Every request goes through one client: exact-host allowlist, https only (unless the
operator lists a host), port allowlist, DNS answers checked for private/loopback/metadata addresses
and the checked IP is the one connected to, redirects re-validated, secrets dropped on cross-origin
redirects, compressed-size bombs capped, binary content refused. A 401/403/429 or a CAPTCHA page
stops collection and puts the source into a cool-down. Nothing bypasses these. Collected text is
reduced to plain text, indicators are defanged, and URLs from feeds are never fetched.
Downloaded files, attachments and scripts are never opened.

**Dedup.** Same source + same id + same content = "unchanged". Same id, changed content = new
revision (old raw kept). Different item with identical normalised text = kept as a duplicate linked
to the first one, so you can still see every source that reported it. This is exact matching, not
paraphrase detection.

**Cursors.** A source's cursor moves in the same database transaction as the stored records, so a
crash can't skip data. OTX/MISP resume from the page they stopped at.

**Reliability vs truth.** `reliability_rating` describes the *source* (analyst-confirmed share,
availability, originality, freshness over 30 days, falling back to your baseline until there's
data). `claim_status` on a record is the truth of *that claim* and only an analyst review changes it.
Ransomware leak-site listings are stored as "unverified claims" and the leak-site links are never visited.

**Tor.** Workers never open Tor. The onion collector asks a separate gateway container that holds
no database or Redis credentials, only an onion allowlist, a shared token and the SOCKS address
(`socks5h`, so names resolve inside Tor). Onion sources need `terms_reviewed` and an `authorization_ref`.
Only collect from sources you are permitted to access.

## What I verified (and what I couldn't)

- 189 tests pass on SQLite and on PostgreSQL 16, including a real Celery worker + real Redis
  that retries a 503 with backoff, and a fake SOCKS5 server for the onion path.
- Live run on real public data: CISA KEV (1,810 entries), CISA ICS CSAF advisories and an RSS feed
  were collected, normalised, deduplicated and attributed; an injected outage was recovered by retry.
- **Not tested live:** URLhaus, OTX, MISP, Telegram and ransomware.live (they need keys or weren't
  reachable from my sandbox). They're tested against synthetic responses I shaped from their docs,
  so check the response fields against your real account first (`python -m scripts.live_check`).
  URLhaus now needs an Auth-Key; ransomware.live's free API is personal-use only, so read its terms.
- `docker compose` is started for real in GitHub Actions on every push.
- `cisa.gov` and `isc.sans.edu` were blocked in my sandbox, so I used CISA's official GitHub mirror
  for the live demo. Both are in the default config.
- Not built: auth beyond two API keys and fuzzy dedup. (Alembic migrations exist since Module 3.)

See `docs/ARCHITECTURE.md` for the design notes.


## Module 6: dashboard

A public version with real data from CISA and SANS is at https://beacon-tower-lac.vercel.app.

I added a read-only 3D dashboard built around a lighthouse. Every buoy in the water is one of my sources, and every indicator is a slab that gets taller with its confidence. Opening one splits it into the parts of its score. No login, own port.

```mermaid
flowchart LR
  B[Browser] -->|GET :8090| N[nginx dashboard]
  N -->|GET /dashboard-api only| A[FastAPI]
  A --> D[(PostgreSQL)]
```

```bash
docker compose up -d --build api dashboard
# then open http://127.0.0.1:8090
```

![The dashboard with demo data](docs/screenshots/dashboard.png)

Details and trade-offs are in [docs/module6-dashboard.md](docs/module6-dashboard.md).


## Monitoring

I added Prometheus and Grafana behind a Compose profile (details in [docs/monitoring.md](docs/monitoring.md)).

```bash
docker compose --profile monitoring up -d --build
# Prometheus http://127.0.0.1:9090   Grafana http://127.0.0.1:3000
```

```mermaid
flowchart LR
  API[FastAPI /metrics] --> P[Prometheus]
  R[(Redis)] --> CE[celery-exporter] --> P
  P --> G[Grafana dashboard + alerts]
```


## Kubernetes (Helm)

The chart is in `helm/beacon-tower/`. It runs on kind or k3d. Full walkthrough in [docs/kubernetes.md](docs/kubernetes.md).

```bash
kind create cluster --name beacon-tower
docker build -t beacon-tower-collector:1.0 . && docker build -f docker/dashboard/Dockerfile -t beacon-tower-dashboard:1.0 .
kind load docker-image beacon-tower-collector:1.0 beacon-tower-dashboard:1.0 --name beacon-tower
helm install beacon-tower helm/beacon-tower -n beacon-tower --create-namespace
```

```mermaid
flowchart LR
  D[dashboard] --> A[api]
  A --> PG[(postgres)]
  A --> R[(redis)]
  W[worker] --> PG
  W --> R
  W -->|443 only| NET((internet))
  B[beat] --> R
  A -.optional.-> O[ollama]
```


## CI/CD

GitHub Actions runs lint, type checks, tests (80% coverage gate), Docker builds, Trivy (fails on CRITICAL), `helm lint` and a schema check. On `main` it pushes images to ghcr.io tagged with the commit SHA and smoke-tests the chart on a kind cluster. See [docs/ci-cd.md](docs/ci-cd.md).

```mermaid
flowchart LR
  P[push / PR] --> T[test] & B[build + Trivy] & H[helm lint + kubeconform]
  T & B & H -->|main only| PUB[push to ghcr.io :sha]
  T & B & H -->|main only| K[kind deploy smoke test]
```

Run the same checks locally:
```bash
ruff check . && black --check . && mypy backend scripts && pytest --cov=backend --cov-fail-under=80
helm lint helm/beacon-tower
```


## Terraform (AWS, optional)

`terraform/` creates a VPC, a locked-down security group, a least-privilege IAM role and an EC2 instance running k3s. Costs a few dollars a month; `terraform destroy` removes everything. See [docs/terraform.md](docs/terraform.md).

```bash
cd terraform && cp terraform.tfvars.example terraform.tfvars   # set allowed_cidr
terraform init && terraform plan && terraform apply
terraform destroy
```


## What I checked in the DevOps parts, and what I didn't

GitHub Actions does the real test on every push:

- It starts the whole Compose stack with monitoring and checks the API, the dashboard, the Prometheus targets, the Celery worker metric, and the Grafana dashboard and alert rule.
- It installs the Helm chart on a kind cluster and checks the API and dashboard through a port-forward.

Not tested yet:

- Terraform passes `fmt` and `validate`, but I never ran `plan` or `apply`.
- The Ollama option was never started, in Compose or in Helm.
- Alerts, MISP and Splunk were only tested against mocked servers.
