# Scan results

[Back to the report](../README.md)

All on 25 December 2026, on commit `65bb0b8`.

## Packages: pip-audit

`pip-audit -r constraints.txt --no-deps --disable-pip`

```text
No known vulnerabilities found
```

## Secrets: Gitleaks 8.30.1

`gitleaks git .`

```text
84 commits scanned.
no leaks found
```

## Code: Bandit

`bandit -r backend api scripts -x backend/tests`

10,490 lines, 0 high, 0 medium, 3 low. I read each one:

| Where | What Bandit says | What I think |
|---|---|---|
| `backend/api/auth.py:47` | Hardcoded password `''` | False alarm. It's the empty value used when a sign-in can't be read, and an empty key is always refused |
| `backend/processors/normalizer.py:7` | Unsafe XML reader | False alarm. Feeds are read with `defusedxml`, with external content switched off. The plain library is only used to write XML and for types |
| `backend/scheduler/jobs.py:46` | Weak random numbers | False alarm. It only spreads out retries |

## Settings: Checkov

`checkov -d . --framework dockerfile terraform helm github_actions kubernetes`

| Area | Passed | Failed |
|---|---:|---:|
| Dockerfiles | 99 | 3 |
| Terraform | 32 | 7 |
| GitHub Actions | 160 | 0 |

Checkov gave no result for the Helm chart, so I don't count it as checked.

- **Docker (3):** no health check inside the image. Compose already checks the API's health, so I left it.
- **Terraform (7):** a public address, all outbound traffic allowed, no network flow logs, no detailed monitoring, the default security group, EBS optimisation and the zone lookup. I've never run this Terraform. I'd fix the outbound rule and turn on flow logs before I do.

## Outside addresses the collector can call

I gave the address checker a list that allows only `www.cisa.gov`:

| Address | Result |
|---|---|
| `http://169.254.169.254/latest/meta-data/` (cloud secrets) | Blocked |
| `https://127.0.0.1/` | Blocked |
| `https://evil.example/` | Blocked |
| `https://www.cisa.gov.evil.example/` | Blocked |
| `https://www.cisa.gov@evil.example/` | Blocked |
| `file:///etc/passwd` | Blocked |
| `https://www.cisa.gov:8443/` | Blocked |
| `https://www.cisa.gov/feed` | Allowed |

## Public site

| Request | Answer |
|---|---|
| `/api/cve?id=CVE-2021-44228'--` | Refused: `ask for one CVE, like ?id=CVE-2021-44228` |
| `/api/live?x=1` | Refused: `this takes no parameters` |
