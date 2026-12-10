# Ingest Volume Reduction Toolkit

| | |
|---|---|
| App ID | `ingest_volume_reduction` |
| Version | 1.0.0 |
| Author | Gaurav Malik |
| Type | App (search heads only; no inputs, no Python) |
| Splunk | Enterprise 9.0+, Splunk Cloud Platform |
| Source | [`ingest_volume_reduction`](../ingest_volume_reduction) |

A free, agent-less way to cut licensed volume without breaking searches. The app finds where licensed volume goes, runs a library of reduction rules on samples of your own events, proves the data is unchanged (structure check and field parity), and gives you the `SEDCMD` to apply.

## Why this design

Template-encoding tools reduce volume by storing a compact form and decoding it at search time. That adds search compute, and data models, `tstats` and Enterprise Security don't see the original fields. This toolkit removes only formatting and constant boilerplate, as ordinary index-time settings, so:

- searches, alerts, data models, `tstats` and ES work unchanged on reduced events
- there's no search-time cost and no external component
- existing index-time masks, filters and routing still apply
- the data stays readable without the app

Savings are smaller than full encoding (typically 10–40% on verbose JSON and XML, little on compact text logs), but they come with no side effects.

## Rules (1.0.0)

| Rule | Safety | What it removes |
|---|---|---|
| `json_whitespace` | lossless | Line breaks and indentation in pretty-printed JSON |
| `xml_whitespace` | lossless | Line breaks and indentation between XML tags |
| `windows_xml_namespace` | lossless | The constant `xmlns` attribute on every XmlWinEventLog event |
| `json_null_members` | review | JSON members whose value is `null` |
| `json_empty_members` | review | JSON members whose value is `""`, `[]` or `{}` |
| `trailing_whitespace` | review | Spaces and tabs at line ends |

Rules are defined once in `rules/rules.json`; `tools/generate.py` builds the lookup and the preview macros from it, so the preview runs exactly the expression you apply. Tests run every rule on fixtures and check that lossless rules leave the parsed JSON/XML identical.

## Dashboards

- **Volume Overview**: licensed GB per day by index and sourcetype, plus a sampled estimate when `license_usage.log` isn't searchable.
- **Find Opportunities**: per-rule savings on a sample, formats and whitespace share, the largest `punct` patterns and event clusters.
- **Preview a Rule**: savings and projected GB per day, structure check, field parity, before/after examples and the configuration to apply.
- **How to Apply**: steps, safety notes and the rule list.

## Contributing rules

Open an issue with an anonymised sample and the boilerplate you'd remove. A rule must be expressible as a single `s/regex/replacement/g` without back-references, and it needs fixtures proving what it keeps.
