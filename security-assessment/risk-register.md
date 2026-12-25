# 3. Risk register

[Control check](control-check.md) · [Report](README.md)

Score = how likely (1 to 5) × how bad (1 to 5). **1 to 5 is low, 6 to 12 is medium, 15 and up is high.** I scored the full version the way it runs today, only on my own computer. The scores are my judgement, not a formula.

| # | Finding | Likely | Bad | Score | What I'd do | Status |
|---|---|:-:|:-:|:-:|---|---|
| F1 | The example settings came with a working Grafana admin password that anyone can read on GitHub | 2 | 3 | 6 Medium | Leave it empty, so nothing starts until I set my own | **Fixed and retested** |
| F2 | Wrong API keys can be tried without any limit | 2 | 4 | 8 Medium | Slow down or block an address after 10 wrong keys in a minute | Open, before anyone else can reach it |
| F3 | Two shared keys, and the logs don't say which one was used | 3 | 3 | 9 Medium | One named key per person, with that name in every log line | Open, before anyone else can reach it |
| F4 | Reports are kept forever and can contain email addresses | 3 | 2 | 6 Medium | Delete raw reports after 180 days | Open |
| F5 | No database backup | 3 | 3 | 9 Medium | A nightly `pg_dump`, and one restore test a month | Open |
| F6 | The public site counts visits but has no privacy note | 3 | 1 | 3 Low | One short line that says what is counted and by whom | Open |
| F7 | The build only stops for critical image findings, not high ones | 2 | 2 | 4 Low | Fail on fixable high findings too | Open |
| F8 | API docs and metrics open without a key | 2 | 2 | 4 Low | Switch them off, or ask for a key, outside my own computer | Open |
| F9 | No incident plan and no way to report a security problem | 2 | 2 | 4 Low | A one-page `SECURITY.md` | Open |
| F10 | Traffic between the app, database and Redis is not encrypted | 1 | 3 | 3 Low | Accept while everything runs on one computer. Turn on TLS if it moves to several | Accepted for now |

An accepted risk still needs an owner and a date. F10 is mine, and I'll look at it again on 30 June 2027 or when the setup changes, whichever comes first.

## F1, before and after

I copied `.env.example`, filled in only the database and Redis passwords, and asked Docker Compose what it would start.

| | Result |
|---|---|
| Before | It would start Grafana with `change-me-before-first-start` as the admin password |
| After | It refuses to start: `required variable GRAFANA_ADMIN_PASSWORD is missing a value` |
