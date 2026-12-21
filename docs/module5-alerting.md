# Module 5: alerting and integrations

Scores are only useful if the right one reaches me at the right time, and if the other tools I
use can read them. This module adds watchlists and alerts, and ways to get indicators out.

## Watchlists and alerts

A watchlist holds entries of four kinds: an exact indicator, a domain (it also matches
subdomains, URLs and emails on that domain, but not look-alikes such as `xample.com`), an IP
range, or an entity name like `Emotet` (which uses the Module 3 links, so it needs two sources
to agree). It has a minimum confidence and a list of channels.

`evaluate_alerts` runs every 2 minutes on its own `alert` queue. It creates **one alert per
watchlist and indicator**. Seeing the indicator again only updates the alert. A second
notification needs both time (24 hours by default) and a real change (the score up by 10), so a
noisy feed cannot keep pinging me.

Each channel is capped per hour (20 by default). Over the cap, a delivery waits and goes out
later instead of being dropped. A failing channel is retried after 5, 10 and 20 minutes, then
marked `gave_up` and left visible in the API. A 429 waits for `Retry-After`.

## Channels

Slack and Discord webhooks, a Telegram bot, SMTP email, and Splunk HEC. A channel is on when its
settings are filled in. Because the feed text is written by strangers, messages are plain text
with indicators defanged, and `@`, `<`, backticks and markup are stripped so nothing pings
or links. Discord also gets `allowed_mentions: none`, Slack gets unfurling and markdown off,
Telegram has no `parse_mode`, and email is `text/plain` over STARTTLS or SSL with no plain-text
fallback. Webhook URLs must be on `hooks.slack.com` or `discord.com`.

Splunk is the exception on purpose: it receives the raw indicator, because a SIEM needs
something it can match and nobody clicks inside it. I can also push the current high-confidence
indicators to HEC with `POST /api/v1/integrations/splunk/push`.

Only the worker gets the channel secrets. The API is where I click things, so I did not want a
Splunk token or MISP key there. The catch: the API cannot see which channels are set up, so the
worker writes the list of configured channel names to the database when it starts and
`/integrations/status` reads that. Secrets are never in that list.

## Getting data out

- **CSV/JSON export** at `/api/v1/export/observables`. Demo data stays out unless asked and has a
  `demo_data` column. Cells that start with `=`, `+`, `-` or `@` get a leading apostrophe,
  because indicator values come from outsiders and spreadsheets run formulas.
- **TAXII 2.1** (read-only) under `/taxii2/`: discovery, collections, objects with pagination,
  `added_after`, `match[type]` and a manifest. Real indicators and DEMO DATA are separate
  collections so they cannot mix. Auth is the same API key, as `X-API-Key` or as the HTTP Basic
  password, since TAXII clients usually send Basic.
- **MISP push.** It defaults to a dry run that only shows the event. A real push needs
  `confirm=true`, its own write key (not the read key used for collection), and creates the event
  with distribution 0 (my organisation only). `to_ids` is only true for confidence 70 and up.

## Decisions and trade-offs

- Deduplication lives in the database (unique alert per pair), so two workers cannot double-send
  even though I also use a lock.
- Throttling counts sent rows in the database instead of keeping a counter in Redis, so it
  survives restarts.
- TAXII builds the whole bundle (up to 5000 indicators) for each request and then slices it.
  Fine for my volume, wrong for a big one.
- Sending several indicators to Splunk is one request each, because `SafeHttpClient` sends one
  JSON body at a time. That is slow past a few hundred.

## What I would improve

- A daily digest channel for low-confidence matches instead of nothing.
- Real TAXII pagination with a cursor in the database.
- Email goes through the standard library, so it does not get the same host allowlist as HTTP
  channels. The SMTP server is whatever I put in the settings.
- I have only tested against mocked servers. I have not sent to real Slack, Discord, Splunk or MISP.
