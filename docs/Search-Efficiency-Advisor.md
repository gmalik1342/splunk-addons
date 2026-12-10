# Search Efficiency Advisor

| | |
|---|---|
| App ID | `search_efficiency_advisor` |
| Version | 1.0.0 |
| Author | Gaurav Malik |
| Type | App (search heads only; no Python, no scheduled searches, no index) |
| Splunk | Enterprise 9.0+, Splunk Cloud Platform |
| Source | [`search_efficiency_advisor`](../search_efficiency_advisor) |

Finds the searches that cost the most and explains **why** and **how to fix them**. It reads the SPL of scheduled, ad hoc and dashboard searches for costly patterns, combines that with real run time (audit trail) and schedule health (scheduler log), and ranks searches by their share of search time, the best proxy for search load and for workload (SVC) cost.

## Checks

| Finding | Severity | Source |
|---|---|---|
| All-time range (`all_time`) | high | SPL + earliest time |
| Real-time search (`realtime`) | high | SPL + earliest time |
| `index=*` (`index_wildcard`) | high | SPL |
| `map` (`map_command`) | high | SPL |
| Skipped runs (`skipped_runs`) | high | scheduler log |
| Run time above half the interval (`runtime_near_interval`) | high | scheduler log |
| `join` | medium | SPL |
| `transaction` | medium | SPL |
| `append` / `appendcols` of an event search (`append_subsearch`) | medium | SPL |
| Leading wildcard in the base search (`leading_wildcard`) | medium | SPL |
| No index in the base search (`no_index`) | medium | SPL |
| Window more than 5× the interval (`window_overlap`) | medium | scheduler log + schedule |
| `sourcetype=*` (`sourcetype_wildcard`) | low | SPL |
| `| search` right after the base search (`late_filter`) | low | SPL |
| Every-minute schedule (`every_minute`) | low | scheduler log |

The score adds 3, 2 or 1 per finding. Findings are hints with an explanation and fix, not verdicts.

## Dashboards

Overview · Scheduled Searches · Ad Hoc and Dashboard Searches · Check a Search (paste SPL; nothing is run) · Rules. Every row links to Check a Search.

## Reuse the macro

```
| rest /servicesNS/-/-/saved/searches count=0
| `sea_lint(search, dispatch.earliest_time)`
| table title sea_score sea_findings
```

## How it relates to RISS

The RISS app (redundant or inefficient search spotting) finds knowledge objects to **remove**: unused, abandoned, zero-result, never-triggered. This advisor focuses on making the searches you **keep** cheaper, by reading their SPL. It's lightweight: dashboards run only when opened, with no scheduled searches, summary index or `join`. The two work well together.

## Development

Rules live in `rules/rules.json`; `tools/generate.py` builds the `sea_rules` lookup and the `sea_lint(2)` / `sea_runtime_findings` macros. `tests/test_lint.py` mirrors `sea_lint` in Python and checks every rule on real-world SPL, including cases that must not be flagged. It also lints the app's own dashboard searches.
