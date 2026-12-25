# Beacon-Tower

**A lighthouse for cyber threats.** It reads public warnings about security holes, puts them in one place, and shows which ones to fix first and why.

**Live site: https://beacon-tower-lac.vercel.app** (free to open, no login)

![The Beacon-Tower home page, with a lighthouse and a list of CVEs](docs/screenshots/live-site.jpg)

## Why I built it

At night, a ship can't see the rocks until it's too late. Companies have the same problem with cyber threats. The warnings are out there, but they're scattered all over the internet.

So I built a lighthouse. Beacon-Tower gathers those warnings in one place and lights up the dangers to look at first.

## How it works

1. **Collect.** It reads public reports from trusted places, like CISA (the US government's cyber security agency) and SANS (a security training group).
2. **Pick out the clues.** It finds the useful bits in each report, such as a known security hole or an attacker's internet address.
3. **Score.** Each clue gets a score out of 100. The score goes up when the source is reliable, when separate sources agree, and when the report is recent.
4. **Show.** The home page lists what to look at first: holes that attackers already use and that CISA added in the last 14 days.

Every CVE (a security hole with an official number) has its own page. It says how urgent it is, what is wrong, which versions are affected and how to fix it. The search box works for any CVE number, even one that isn't in my list.

![A CVE page showing how urgent it is, its severity and the fixed versions](docs/screenshots/cve-page.jpg)

I only collect public information, and I follow each site's rules. Nothing from a report is ever opened or run.

## An investigation I wrote

I picked one CVE from the site and worked through it like a SOC analyst: what it is, who is at risk, how to spot it in Splunk and how to fix it. It's here: [CVE-2026-123903 in VMware vCenter](docs/investigations/CVE-2026-123903.md).

## A security assessment I did

I also checked Beacon-Tower the way a security team checks a new system: 14 questions, 20 controls matched to ISO 27001 and NIST SP 800-53, access tests, and a risk register with 10 findings. It's here: [security assessment](security-assessment/README.md).

## How I run it

The live site is a small version that only covers CVEs. The full project also tracks IP addresses, file hashes, links and threat actors. To run the full project on my own computer, I use [Docker](https://www.docker.com/products/docker-desktop/), which installs and starts all the parts for me.

```bash
git clone https://github.com/AhmedCyber-01/Beacon-Tower.git
cd Beacon-Tower
cp .env.example .env
```

I open the new `.env` file and fill in my own passwords. Then I start it:

```bash
docker compose up -d --build
```

After that, the page is at http://127.0.0.1:8090.

## What's tested and what isn't

The live site runs on real reports from CISA and SANS, and my automatic tests run every time I change the code.

I've also written connections for OTX, URLhaus, MISP, Telegram and ransomware.live. I've only tested those with sample data so far, so they still need a try with real accounts.

## How I built it

I built this with Claude as my coding partner, and it wrote a lot of the code. I chose the idea, the rules it has to follow and what goes in it, and I ran it on my own Kali machine.

## What I used

Python, FastAPI, PostgreSQL, Redis, Celery, Docker, Kubernetes, Terraform, Grafana and GitHub Actions.

The code is free to use under the [MIT License](LICENSE).

The technical details are here:

- [Technical reference](docs/technical-reference.md): setup, settings, every endpoint and what I tested
- [Architecture](docs/ARCHITECTURE.md): how the parts fit together
- [Scoring](docs/module3-scoring.md): how the score is worked out
- [Kubernetes](docs/kubernetes.md), [monitoring](docs/monitoring.md), [CI/CD](docs/ci-cd.md) and [Terraform](docs/terraform.md)
