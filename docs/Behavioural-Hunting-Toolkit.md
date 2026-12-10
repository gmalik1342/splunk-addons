# Behavioural Hunting Toolkit

Free, knowledge-only Splunk app (`behavioural_hunting_toolkit`) for behaviour-based threat hunting. It reads the
CIM data models, so one set of hunts works for every CIM-mapped source. Each hunt scores what it finds, and
**Hunting Leads** adds the scores per host, source and account, so entities showing several kinds of suspicious
behaviour rank above entities that trip one noisy rule many times.

## Hunts

| Page | Finds | Data model | Score |
|---|---|---|---|
| Authentication Attacks | Brute force, password spray, distributed brute force; names accounts that then logged in | Authentication | 6–7, +3 on success |
| Beaconing | Regular contacts, judged by the coefficient of variation of the gaps (jitter-tolerant, interval-independent) | Web or Network_Traffic | 5, or 7 at ≤5% variation |
| Suspicious Processes | 21 weighted indicators (encoded/obfuscated PowerShell, download cradles, credential dumping, Defender tampering, log clearing, shadow-copy deletion, persistence, web server or Office spawning shells…), mapped to ATT&CK | Endpoint.Processes | sum of indicators |
| Look-alike and Rare Binaries | svch0st.exe / scvhost.exe / svchosts.exe / svchst.exe; known binaries outside their folder; rare paths | Endpoint.Processes | 7–8 |

## Setup

1. Install on search heads with the Splunk Common Information Model add-on and the add-ons for your data.
2. **Setup and Data** shows which data models have data.
3. Run each hunt page over a day, then allowlist scanners, gateways, update servers and admin tools on **Tuning**.
4. Enable the five scheduled hunts (disabled at install). They write findings, not raw events, to `index=summary`
   (change in the `bht_collect` and `bht_leads` macros).
5. Accelerate the data models and set `bht_summariesonly` to `summariesonly=true` for large environments.

## Thresholds (macros)

`bht_auth_window` 10m · `bht_bf_min_failures` 10 · `bht_spray_min_accounts` 10 ·
`bht_spray_max_failures_per_account` 3 · `bht_distributed_min_sources` 8 · `bht_beacon_min_contacts` 24 ·
`bht_beacon_min_interval` 10 s · `bht_beacon_max_variation` 0.15 · `bht_beacon_max_sources` 3 · `bht_min_score` 6 ·
`bht_symbol_min_length` 80 · `bht_symbol_ratio` 0.3 · `bht_long_command_length` 1500 · `bht_rare_max_hosts` 2

## Building

`./build.sh` checks the generated lookups and macros are current with `rules/`, runs the tests, packages the app and
runs AppInspect with the cloud tags. Edit `rules/*.json` or `tools/static_macros.conf`, then run
`python3 tools/generate.py`.

## Credits

Original detection logic. Some ideas were inspired by public community work on behavioural hunting in SPL, notably
by Alex Teixeira (spl.ninja); no code from it is included.

## Release notes

* **1.0.0** – First release.
