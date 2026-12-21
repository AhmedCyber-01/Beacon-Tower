# Architecture notes

```
beat (every 60s) -> dispatch_due_sources -> Redis queue -> worker: collect_source
                                                   |
        execute_collection  (Redis lock per source, one run at a time)
          1. read Source row, check enabled / cool-down / quota, open CollectionRun
          2. Collector.collect()      network only, returns RawItem objects, no DB access
          3. process_items()          normalise -> validate -> dedup -> store raw + record
          4. in ONE transaction: save cursor, run counters, health, quota, reliability
          5. retryable fault -> Celery retry with exponential backoff + jitter
```

Source health states: `healthy`, `degraded` (temporary trouble), `rate_limited` (waits for the
source's own Retry-After), `blocked` (401/403/CAPTCHA: backs off 6h, never retried automatically),
`misconfigured`, `failed` (3+ consecutive failures).

Tables: `sources`, `collection_runs`, `collection_errors`, `raw_documents` (exact bytes),
`intelligence_records` (plain text), `analyst_reviews`, `reliability_snapshots`.

Adding a source type: subclass `BaseCollector`, return `FetchResult`, register it in
`collectors/registry.py` with its minimum polling interval and rules. Add the credential host
setting in `config.py` if it needs a secret.

Dashboard numbers all come from `services/monitoring.py` queries; nothing is hardcoded.
The dashboard only writes untrusted text with `textContent` and the page ships a strict CSP.
