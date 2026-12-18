# Global Bug Bounty Radar

A Friday digest of public bounty disclosures, research topics, program news and open-source releases. Read [this week's report](weekly.md). Dates are UTC. The coverage window runs from Friday through Thursday.

## Run

Use Python 3.12. Install with `python -m pip install -r requirements.txt`. Run `python -m unittest -v`, then `python radar.py`. This produces weekly.md and history.json. A local run does not send messages unless you supply --publish.

## Automation and Discord

The workflow runs daily at 06:27 UTC on a standard public GitHub runner. On Friday the reporting window rolls forward. A per-channel receipt suppresses another notification for the same window. A missing webhook or failed delivery can be retried on a later run. Use Actions → Bug Bounty Radar → Run workflow for an immediate run. The job skips private repositories, caps runtime at eight minutes and uses no caches or Actions artifacts. Runtime and failures appear in the Actions tab. No paid API or model is used.

Create a Discord incoming webhook for each desired channel. In repository Settings → Secrets and variables → Actions, add a repository secret named DISCORD_WEBHOOKS. Enter a JSON object, for example {"weekly-report":"YOUR_WEBHOOK_URL"}. Replace the placeholder with the full webhook URL. Channel names are the headings in weekly.md, plus weekly-report. Missing channels are optional. Messages suppress mentions. The workflow only reports successful delivery after a response from Discord. A failure between delivery and the git push can cause a duplicate.

## Architecture

    public metadata → bounded Python collectors → dated observations → retained JSON history
                                                               ↓
                             Friday–Thursday window → topic ranking → Markdown + Discord

## Evidence and ranking

GitHub and HackerOne supply weakness labels when available. Other headlines supply one-, two- and three-word phrases. Terms sharing identical document membership collapse into one cluster. Rankings use normalized weighted signals and a frequency/inverse-frequency tie break. Research mentions count distinct configured publishers. Platform announcements and tool releases appear separately from ranked topics. Novelty means absent from the previous sample. Severity comes from the publisher. Votes measure sampled community attention. A payout flag only indicates whether an award was confirmed. Unknown inputs drop out of the score denominator. Use the evidence links to read the source and understand the finding.

Growth requires two weeks of successful daily source checks. It counts sampled publications, not the prevalence of weaknesses. Syndication, tooling terminology, overlapping weakness labels and changes in source coverage can skew rankings. Suggested learning priorities are rules, not predictions. The lab exercise rotates weekly and is intended for a private local instance.

## Coverage

config.json lists active sources. HackerOne disclosure IDs come from the open reddelexc/hackerone-reports index. Publication dates, titles, weakness labels and payment flags are checked against public HackerOne report metadata. Collection samples eight indexed reports per run. YesWeHack compares the official public directory's displayed scope count and reward bounds against earlier snapshots. An initial listing establishes a baseline. A newly observed listing alone cannot verify a launch. Amounts in program changes are published reward bounds, not payouts. Program news comes from dated platform posts. Read official rules for current scope.

CISA entries use the catalog addition date. Advisory entries use publication dates. Tool metadata uses official repository and release endpoints, with unknown hardware requirements explicitly marked. Release coverage is a configurable watchlist. GitHub, CISA, HackerOne, YesWeHack and feeds have different coverage windows. HackerOne index ordering, unindexed programs, unpublished payouts and releases missing from the sampled pages limit completeness.

## Maintenance

Source rows contain a publisher name, adapter kind and HTTPS URL, or owner/repository for tools. Use research or platform for RSS/Atom. Add other formats in collect(). Probe a source, inspect dates and original links, and run the tests before enabling it. Public endpoints can change access policy or limits. The collector uses bounded responses, sequential requests, timeouts and one retry on transient errors. It skips rate-limited sources. It never follows an advisory link to test an asset.

Edit weights and weeks in config.json to change scoring and active retention. Use nonnegative weights. history.json keeps observations, coverage, topic snapshots, program baselines and delivery receipts. Git history retains previously committed versions.

## Troubleshooting

An empty section means no qualifying dated observations in the sampled window. Check the workflow log for unavailable sources. If the report updates but Discord stays silent, check the secret name, channel names, channel permissions and existing receipts. If the git push fails, allow workflow write access and check default-branch restrictions. The secret must be configured separately in this repository.

## References

[HackerOne public disclosure index](https://github.com/reddelexc/hackerone-reports), [GitHub advisory API](https://docs.github.com/en/rest/security-advisories/global-advisories), [feedparser](https://feedparser.readthedocs.io/), [GitHub Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions).
