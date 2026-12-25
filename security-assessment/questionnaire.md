# 1. Questionnaire

[Report](README.md) · Next: [Control check](control-check.md)

These are the questions I'd ask a project team before their system goes live. Here I'm also the owner, so I answered them myself and then checked each answer in the code, the settings or a test. The last column says how.

| # | Question | Answer | How I checked |
|---|---|---|---|
| 1 | What does it do? | Collects public threat reports, picks out indicators and scores them | [README](../README.md) |
| 2 | Who uses it? | Anyone can open the public site. The full version is only for me, on my own computer | `docker-compose.yml`: every port is bound to `127.0.0.1` |
| 3 | What data does it hold? | Public reports and the indicators in them: CVEs, IP addresses, domains, file hashes | `backend/database/models.py` |
| 4 | Any personal data? | **Possibly.** The full version also picks out email addresses found in reports | `backend/processors/ioc_extractor.py` |
| 5 | Does the public site ask for personal data? | No accounts and no forms, only a CVE search. It counts visits with Vercel Web Analytics | `deploy/vercel/build.sh` |
| 6 | How do people sign in? | With one of two API keys: admin or reader. No personal accounts and no MFA | `backend/api/auth.py` |
| 7 | Where are the secrets kept? | In environment variables. Only the service that needs a secret gets it | `docker-compose.yml`, plus a scan of the full git history |
| 8 | Is data encrypted while moving? | Yes to outside sources (HTTPS only by default). **No** between my own containers | `backend/security/url_guard.py`, `docker-compose.yml` |
| 9 | Which other companies are involved? | Vercel runs the public site. GitHub holds the code and builds it. AI providers are off unless I switch them on | `vercel.json`, `.env.example` |
| 10 | How are code changes checked? | Tests, code checks and an image scan run on every push | `.github/workflows/ci.yml` |
| 11 | What is logged? | Every API request, with time, path, result and a request number. **Not** which key was used | Log lines from my test run |
| 12 | Are there backups? | **No** | No backup job anywhere in the repo |
| 13 | How long is data kept? | **Forever.** Nothing deletes old reports | `backend/scheduler/jobs.py` |
| 14 | What happens in an incident? | **There is no written plan** | No `SECURITY.md` or runbook in the repo |

The bold answers are the ones that turned into findings.
