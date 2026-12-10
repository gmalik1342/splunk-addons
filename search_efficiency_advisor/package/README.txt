Search Efficiency Advisor
=========================
Author:  Gaurav Malik
Version: 1.0.0
License: Apache License 2.0 (see LICENSES/LICENSE.txt)

Find the searches that cost the most, and learn exactly why and how to fix
them.

The advisor reads the SPL of your scheduled reports and alerts, ad hoc
searches and dashboard searches, and flags costly patterns: all-time ranges,
index=*, real-time searches, map, join, transaction, append, leading
wildcards, searches without an index, sourcetype=* and late | search
filters. It combines those findings with real run time from the audit trail
and the scheduler log (skipped runs, run time close to the schedule
interval, time windows that re-read the same data, every-minute schedules)
and ranks searches by their share of search time. Each finding comes with
the reason it costs and how to fix it.

Run time is the best available proxy for search load and, on workload (SVC)
licensing, for cost.

Lightweight by design: no Python, no scheduled searches, no summary index
and no data collection. Every dashboard runs only when you open it.

Dashboards
----------
  Overview                   run time by search type (scheduled, ad hoc,
                             dashboard, acceleration), scheduler health,
                             most common findings, top 10 searches
  Scheduled Searches         every scheduled search with share of scheduler
                             run time, runs, skips, average and max run
                             time, interval, window, score and findings
  Ad Hoc and Dashboard       the most expensive ad hoc and dashboard
  Searches                   searches from the audit trail, with findings
  Check a Search             paste any SPL: score, findings, why and how to
                             fix (nothing is run)
  Rules                      every check with its explanation and fix

Every table row links to Check a Search for that SPL.

Findings and score
------------------
  high (3):   all_time, realtime, index_wildcard, map_command,
              skipped_runs, runtime_near_interval
  medium (2): join, transaction, append_subsearch, leading_wildcard,
              no_index, window_overlap
  low (1):    sourcetype_wildcard, late_filter, every_minute
Findings are hints, not verdicts: some searches need join or a long window.

Use with the macro in your own searches
---------------------------------------
  | rest /servicesNS/-/-/saved/searches count=0
  | `sea_lint(search, dispatch.earliest_time)`
  | table title sea_score sea_findings
sea_lint(<spl_field>, <earliest_field>) adds sea_findings (multivalue rule
IDs) and sea_score to every row. The sea_rules lookup has the explanation and
fix for each rule ID.

Requirements
------------
* Splunk Enterprise 9.0+ or Splunk Cloud Platform. Install on search heads.
* Users of the dashboards need to read the _audit and _internal indexes and
  the saved/searches REST endpoint (admin, sc_admin or a similar role). Check
  a Search works for every user.
* Saved searches are read from the local search head (splunk_server=local).

Related apps
------------
To find knowledge objects that are unused or redundant (never viewed, zero
results, no actions), use a redundancy tool such as the RISS app alongside
this one. This advisor focuses on making the searches you keep cheaper.

Support
-------
Community supported: https://github.com/gmalik1342/splunk-addons/issues
New rule ideas with example SPL are welcome as issues.

This is an independent community app. It is not affiliated with, developed,
endorsed or supported by Splunk LLC.

Release notes
-------------
1.0.0  Initial release: 11 SPL text checks and 4 schedule checks, sea_lint
       macro, Overview, Scheduled Searches, Ad Hoc and Dashboard Searches,
       Check a Search and Rules dashboards.
