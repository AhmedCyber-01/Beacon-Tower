# Security assessment of Beacon-Tower

I built Beacon-Tower, so I know what it's supposed to do. This time I looked at it the way a security team looks at a new system before it goes live: ask questions, check the controls, collect proof, score the risks and say what should happen next.

**Date:** 25 December 2026 · **Version:** commit `65bb0b8` · **Owner and assessor:** me

## The short version

The basics are strong. Access rules work, no secrets have leaked and no package has a known vulnerability. The gaps are in the things around the code: backups, how long data is kept, who did what, and what I'd do in an incident.

| | |
|---|---|
| Controls checked | 20: 8 met, 7 partly, 5 not met |
| Findings | 10: 5 medium and 5 low, none high |
| Fixed and retested | 1 |

**My decision**
- **Public site: fine to keep running.** It has no accounts, holds no secrets and takes only a CVE number.
- **Full version: keep it on my own computer.** Nobody else should reach it until F2, F3 and F5 are fixed.

## Three things I'd fix first

1. **Name the keys (F3).** Two shared keys means that if something is changed, I can't tell who did it.
2. **Back up the database (F5).** Today, one deleted Docker volume loses everything it collected.
3. **Limit wrong keys (F2).** I sent 100 wrong keys in a row. All were refused, but nothing slowed me down.

## The papers

1. [Questionnaire](questionnaire.md): 14 questions, with how I checked each answer
2. [Control check](control-check.md): 20 controls, matched to ISO 27001 and NIST SP 800-53
3. [Risk register](risk-register.md): every finding with a score, a fix and a status

## What I ran

| Check | Tool | Result |
|---|---|---|
| Who can do what | [My own script](evidence/access-test.sh) | 7 of 7 as expected ([output](evidence/access-test.txt)) |
| Vulnerable packages | pip-audit | None known |
| Code problems | Bandit | 3 low, all false alarms ([why](evidence/scan-results.md)) |
| Secrets in git history | Gitleaks | None in 84 commits |
| Docker and Terraform settings | Checkov | 10 suggestions, no changes made ([list](evidence/scan-results.md)) |
| The project's own tests | pytest | 436 passed, 1 skipped |

![My access test: blocked cases, allowed cases and gaps](evidence/access-test.png)

To repeat the access test:

```bash
pip install -r requirements-dev.txt -c constraints.txt
bash security-assessment/evidence/access-test.sh
```

## What this doesn't prove

- **I checked my own work.** A real assessment needs someone independent.
- I tested the full version on one computer with SQLite, not the whole Docker setup.
- I only sent two harmless bad requests to the public site. I didn't scan it.
- I didn't scan the container images again. The build does that on every push.
- The Terraform files have never been used, so I only checked them on paper.
- This is practice with the ISO and NIST controls. It isn't a certification.

I did this with Claude as my assistant, like the rest of the project. It helped me run the scans and write this up.
