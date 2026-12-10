# Secrets Hygiene Scanner

| | |
|---|---|
| App ID | `secrets_hygiene_scanner` |
| Version | 1.0.0 |
| Author | Gaurav Malik |
| Type | App (search heads only; no Python, no inputs, no index of its own) |
| Splunk | Enterprise 9.0+, Splunk Cloud Platform |
| Source | [`secrets_hygiene_scanner`](../secrets_hygiene_scanner) |

Finds credentials exposed in Splunk, in **Splunk itself** and in **your indexed data**. Every finding is masked: matches are shown as their first four characters and length, and text is shown redacted. Raw events are never displayed.

## Coverage

| Page | What it finds |
|---|---|
| Search History | Secrets typed into searches (`pass=`, Authorization headers, keys in `curl`/`rest`), kept in `_audit` for its retention |
| Knowledge Objects | Secrets in saved searches and alerts (including alert action settings such as webhook URLs), macros and dashboards |
| Lookups | Credential-like column names and secrets in values of any CSV lookup or KV Store collection |
| Access to Stored Secrets | Roles with `list_storage_passwords` or `admin_all_objects` (they can read every stored secret) and their users |
| Index Scan | On-demand scan of chosen indexes: fast (distinctive patterns) or deep (adds URL passwords and `password=`/`token=` values) |
| Monitoring | Two scheduled scans, disabled at install, writing masked findings to the summary index |

## Patterns (1.0.0)

High confidence: private key blocks, AWS access key IDs, GitHub tokens, Slack tokens and webhook URLs, Google API keys, Stripe live keys, Azure storage account keys, JWTs, passwords in URLs. Medium confidence: Authorization headers with a credential, and `password`/`secret`/`api_key`/`token` assignments (placeholders are ignored).

Each scan searches first for index terms every match contains (for example `AKIA*`, `xox*`, `"PRIVATE KEY"`), then confirms with the pattern's regex, all in SPL.

## Compared with an index-only scanner

Index-only credential scanners find secrets logged in your data. This app does that too (on demand or scheduled), and also covers the places nobody else scans: search history, knowledge objects, lookups and stored-secret access. It needs no Python and no scripted input.

## Development

Patterns live in `rules/patterns.json`; `tools/generate.py` builds the `shs_patterns` lookup and the `shs_detect(1)`, `shs_redact(1)`, `shs_prefilter` and `shs_prefilter_narrow` macros. The tests:
- check every pattern on positive and negative samples, which are assembled at runtime so no secret-shaped string is ever committed
- check that every positive sample contains its prefilter terms
- check that masking and redaction never reveal the secret
- check that no dashboard or scheduled search outputs raw or secret-bearing text
