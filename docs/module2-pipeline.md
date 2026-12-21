# Module 2: normalisation and enrichment

I built this because Module 1 collects text, but an analyst needs indicators: which IPs,
domains, hashes and CVEs are in all of that text, whether they are real, and how many
independent sources mention them. This module turns records into deduplicated indicators
with evidence, optionally enriches them, and exports STIX 2.1.

## How it flows

1. Module 1 stores a record (plain text, already cleaned).
2. A Celery task, `extract_pending`, finds records whose `ioc_revision` is behind their
   `revision`. That means new records, edited records, and every record that existed before
   this module. I chose this over hooking into the collector so a crash can never lose work:
   the next tick simply picks up what is left, and it backfilled my old data for free.
3. For each record it extracts indicators, drops false positives, and stores one
   `observable` per (type, value) plus one `sighting` per place it was seen.
4. A second task, `enrich_pending`, looks up indicators with whatever providers are set up.
5. `GET /api/v1/stix/bundle` builds STIX objects from what is stored.

## Decisions I made, and why

**Evidence, not just a verdict.** Every sighting stores the field, the character span and a
short snippet. I did that so that later I can show *why* an indicator is in the system, and
so that nothing the AI layer says in Module 4 can be separated from its source text.

**Defanged text is refanged before matching.** `hxxps://evil[.]example` is the normal way
reports write indicators. The offsets point into the refanged text, so I store the refanged
snippet and a `was_defanged` flag.

**False positives are counted, not stored.** Private and reserved addresses, well-known
resolvers, top sites and known-benign hashes are dropped with a reason, and the counts show
up in the task result. A full URL on a big site (a payload on a code host, say) is kept,
because attackers do use those. Only the bare site is dropped.

**Starter lists, not a pretend complete list.** The top-sites list is about 90 domains I
wrote by hand. I did not bundle a sinkhole list because I could not check one offline, and
a wrong entry would silently hide a real indicator. The file is there and empty. This is the
most obvious gap in this module.

**File names that are also domains.** `install.sh`, `README.md` and `main.py` all end in
real top-level domains. A bare domain with one of those endings is ignored unless it was
defanged or sits inside a URL.

**Nothing leaves the machine unless I turn it on.** Looking up an indicator tells the
provider what I am investigating. `NW_ENRICH_EXTERNAL` is false by default. KEV (answered
from my own database) and GeoIP (local database file) never go out. VirusTotal and AbuseIPDB
also need keys, and a missing key is a clean skip with a reason in
`/api/v1/enrichment/providers`.

**Providers can only talk to their own hosts.** Each provider gets its own small allowlist
and goes through the same safe HTTP client as the collectors (SSRF checks, size limits,
redirect checks). A redirect to anywhere else is refused.

**Rate limits live in Redis.** Each provider has a minimum spacing between calls (VirusTotal's
free tier is 4 a minute, so 15.5 seconds). A 429 pauses the provider for the `Retry-After`
time, up to an hour. A rejected key pauses it too. Failed lookups back off 15 minutes, 30,
60 and so on.

**Third-party answers are untrusted.** Each provider picks the fields it wants and cleans
the text and numbers. Nothing is copied through whole.

**Demo data stays demo.** Sources have an `is_demo` flag. Observables, entities, records and
STIX objects derived from them carry it, the API says `DEMO DATA`, and the STIX export leaves
them out unless I ask. A CVE seen only in a demo source can never look like it is in CISA's
KEV list.

## What I ran into

- My first IPv6 pattern read `::ffff:8.8.4.4` as the address `::ffff:8`. A test caught it.
- The email finder as a regex was quadratic on long strings with no `@`. I now find each `@`
  and look a bounded distance either way. There is a test that throws hostile input at it.
- My first filter test failed because documentation addresses (`198.51.100.x`) are correctly
  treated as non-public, which meant the demo data produced no indicators. Demo sources now
  skip that one rule.
- Module 1 created tables with `create_all`. I added Alembic with a baseline that skips
  itself on databases Module 1 already built, and tests for both upgrade paths.

## What is not done, and what I would improve

- I have not run the Docker build, the full Compose stack, or a real Celery worker against
  Redis. The tests use an in-memory stand-in for Redis and mocked HTTP.
- No provider has been called for real, so the response shapes for VirusTotal, AbuseIPDB,
  NVD and EPSS come from their documentation, not from live answers.
- Malware and threat-actor names come from a small dictionary (`data/entities.seed.json`).
  It is exact and case-sensitive on purpose. Module 3 is where real correlation happens.
- BTC wallets are exported with a custom pattern because STIX 2.1 has no wallet type.
- `.onion` domains are not extracted.
- I would like a bigger, refreshable top-sites list and a verified sinkhole list.
