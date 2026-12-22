# Module 3: correlation and risk scoring

Module 2 told me *what* indicators are in the feeds. This module answers the next question I
kept asking myself: how much should I believe each one? I wanted a number from 0 to 100, but
I did not want a number I could not explain, so every score stores the working that produced it.

## How it flows

1. `score_pending` runs every 3 minutes on its own `score` queue.
2. First it maps new or edited records to ATT&CK techniques (`attack_revision` works like
   `ioc_revision` did in Module 2, so a crash never loses work).
3. Then it picks indicators that were never scored, seen again since the last score, or last
   scored more than 6 hours ago (that last rule is what lets scores decay on their own).
4. For each one it refreshes the links to entities, then recomputes the score and stores the
   breakdown.

## The score

Four parts, each from 0 to 1, then a weighted sum:

| Part | Weight | What feeds it |
|---|---|---|
| source reliability | 35% | the Admiralty letters of the independent sources that reported it |
| corroboration | 25% | how many independent sources: 1 gives 0.20, 2 gives 0.55, 3 gives 0.75, 4 gives 0.90, more gives 1 |
| recency | 20% | the decay curve for the indicator type, measured from the last sighting |
| enrichment | 20% | AbuseIPDB confidence, VirusTotal engines, newly registered domains |

CVEs also get points on top: +15 if the CVE is in CISA KEV, and up to +10 from the EPSS score.
Those points shrink with age too, so an old CVE does not sit at the top forever.

If a part has no data (nothing has been enriched yet, say), I leave it out and the other parts
share its weight. I did this because the other option, scoring it as zero, would make every
indicator look weak until I paid for API keys.

**Independent sources.** Two sources count as independent unless one is a repost of the other.
Module 1 already marks a record whose text matches an earlier record as `duplicate_of`, so I
skip those. It is a crude test. A source that rewrites someone else's report still counts as a
second source, and I have no way to see that yet. The one case I do handle is CISA: all its feeds
count as one source, because CISA repeating itself is not a second opinion.

**Admiralty letters.** `A` completely reliable down to `E` unreliable, and `F` for "cannot be
judged". If I have not set a letter on a source, it comes from `base_reliability`
(0.85 and up is A, 0.70 B, 0.55 C, 0.40 D, below that E). `F` is only ever something I choose.
I give `F` a low but not zero value, because an unknown source is not the same as a bad one.
I set a letter with `PUT /api/v1/sources/{id}/grade`.

**Decay.** Half-lives per type, in days: IPs 14, URLs 14, domains 30, emails 60, hashes 180,
CVEs and BTC 365. A CVE in KEV decays four times slower. Anything can be overridden with
`NW_DECAY_HALF_LIFE_DAYS='{"ipv4": 7}'`. These numbers are my judgement, not measured. I picked
them by thinking about how long an address stays under one owner's control, and they are the
first thing I would want to check against real data.

## Explaining a score

`GET /api/v1/observables/{id}/score` returns each part with its value, weight and points, plus
a sentence for each reason (for example `Feed A: grade A (completely reliable, derived from
base_reliability)`), and the history of the score. The same breakdown is stored, so it is not
rebuilt from guesses later. When the score does not change I update the stored working in place,
and I only add a history row when the number moves.

## Correlation

An indicator is linked to a malware family, threat actor, campaign or CVE only when two
independent sources published a record containing both. A single feed saying "this IP is
Emotet" is a claim. Two unrelated feeds saying it is a pattern. The link is called
`co-mentioned` because that is all the evidence shows. I am not saying who is behind anything.

Each link keeps the source ids, up to ten evidence snippets and `valid_from` / `valid_to`. If
nobody has reported the pair for 90 days, `valid_to` is set. If it comes back, `valid_to` is
cleared. I do not delete links, so I can still see what was believed earlier.

Campaigns come from a short dictionary in `data/entities.seed.json`, the same way malware and
actors do, so it only finds the six I typed in.

## ATT&CK

I bundled a small hand-picked subset of ATT&CK (about 50 techniques) in
`data/attack_techniques.json`. A record maps to a technique in two ways: it contains the
technique id (`T1566.001`), or it contains one of the technique's phrases as whole words. The
exact span and the rule that matched are stored, and `GET /api/v1/observables/{id}/attack`
returns them. No guessing and no AI involved, which is also why coverage is thin.

## What I would improve

- The weights and half-lives are mine. I would like to measure them against later analyst reviews.
- Independence is only "not an exact duplicate". Detecting rewrites needs fuzzy matching.
- ATT&CK coverage is small and phrase matching misses anything worded differently. Module 4
  could suggest techniques, but each suggestion would still need the text that supports it.
- Scoring all indicators in batches every 3 minutes is fine for thousands, not millions.
- Enrichment is only refreshed when the 6 hour rescore comes round.
