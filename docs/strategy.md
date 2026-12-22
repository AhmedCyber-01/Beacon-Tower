# Where Beacon-Tower fits

I'm building Beacon-Tower as a portfolio project, but I don't want it to be "OpenCTI with a different skin." This is my attempt to work out why it should exist, what I'm going to build because of that, and what I'm only going to try.

A caveat: this is based on what I already know about OpenCTI, MISP and IntelOwl. I haven't re-checked their latest releases. OpenCTI in particular ships AI features quickly, so I'll verify every competitor claim here before it goes in the main README.

## What I see in the market

| Platform | What I think it does well | What it leaves open for me |
|---|---|---|
| OpenCTI | STIX knowledge graph, lots of connectors | Heavy to run (Elasticsearch, RabbitMQ and more), and analysts spend a lot of time curating data |
| MISP | Sharing and community correlation | Event-centric, dated UI. It answers "what was shared?", not "does this matter to me?" |
| IntelOwl | Enriching a single observable on demand | No memory of what it has seen, no feed or knowledge base |
| Commercial tools (Recorded Future, Mandiant) | Relevance and curation | Paid and closed, and I can't check how a score was made |

Three gaps stood out:

1. Nothing open-source answers "does this touch me, today?" without a lot of setup.
2. Intel and detection stay separate. Rules get drafted but never tested against real logs.
3. Scores and AI summaries are asserted, not backed by visible evidence.

Some things I'm **not** going to pitch as differentiators, because the others already have them: STIX export, confidence scores, score decay and ATT&CK mapping. MISP and OpenCTI both have decay models. I'm still building these because they're needed, but they aren't why Beacon-Tower exists.

## The idea

The name already gave me the metaphor. A night watch hands over at shift change: what changed, what matters, what's still open. So the pitch is:

> Know what changed. Know if it's yours. Prove it.

## What I'm going to build

**1. My Exposure (relevance first).** I describe my org once: tech stack, vendors, sector, IP ranges, domains. The home screen then shows a ranked "touches me" list and collapses everything else. Behind it is an org-profile table, CVE-to-product matching, IP and domain matching, and KEV and EPSS as ranking inputs. It's all deterministic, with no AI. This is the highest-value one, so I want the org profile and watchlists earlier than Module 5.

**2. Show-your-work intelligence.** Every claim, ATT&CK mapping and AI sentence gets a "why" button that opens the exact source passage. Claims are stored as claim, source, quote span and who extracted it. For LLM output I require a verbatim quote and check it by string match against the stored source text. If the quote isn't in the source, the claim is rejected. That also helps against prompt injection. This is my best AI story because it can be checked.

**3. Detection in the loop.** A report or indicator gets a draft Sigma rule. I compile it to Splunk SPL with pySigma and backtest it over the last 30 days of my own logs. It shows hit count, noisiest hosts and ATT&CK coverage gaps. Every rule stays marked "DRAFT – needs analyst review." I run Splunk locally, so I can demo this. It needs a read-only Splunk token from an env var or Kubernetes Secret, and I want to settle the exact scope of that access before I build it.

**4. Measured source reliability.** The A–F rating starts as a default, then moves with a track record: how often a source's IOCs were later corroborated, how often they were false positives, and whether it reported first or late. It's counting plus analyst feedback ("false positive", "confirmed"), no ML.

**5. Shift Brief.** One page since my last visit: new items touching me, scores that moved and why, newly KEV-listed CVEs, sources that went quiet or broke, plus handover notes. It's a diff over the database. The Module 4 daily brief summarises this diff, so AI is the last step, not the foundation. This is also the screen that will give the dashboard its identity.

## What I'm only going to try

**6. Early-signal radar.** A "rising" list of CVEs and malware names ranked by how fast they gain attention: change in EPSS, mention counts across my sources, public PoC appearance. I'll backtest it against KEV history and publish the real precision, even if it's mediocre. It may not beat simply watching EPSS, so I won't promise it.

**7. Time-travel graph.** A time slider on the relationship graph showing which domain pointed at which IP, and when. The UI is hard to get right, but the data fields (`valid_from`, `valid_to`) are cheap to add now.

## Where AI goes, and where it doesn't

I'll use it for pulling structured claims out of reports (with verified quotes), grouping duplicate entity names, summarising the daily diff, and drafting rules for testing.

I won't use it for scoring, enrichment, dedup or IOC extraction. Rules and counting are better there, and I can explain them. Natural-language search stays a small search box, not the main feature.

## Open-source angle

- Light to run: one `docker compose up` on a laptop.
- A collector SDK where each collector declares its robots.txt handling, rate limits and terms in a manifest, so collecting legally is built into the plugin format.
- A small labelled test set for IOC extraction and defanging that others can contribute to and compare against.
- Hostile-content handling as a stated feature, since most CTI tools don't mention it.

## What this changes for Module 2

A few choices are cheap now and painful later, so they go into the Module 2 schema:

- A claims/evidence table with source spans.
- `valid_from` and `valid_to` on relationships.
- An org profile table.
- A feedback table for analyst verdicts.
