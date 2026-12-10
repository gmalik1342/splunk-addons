Ingest Volume Reduction Toolkit
===============================
Author:  Gaurav Malik
Version: 1.0.0
License: Apache License 2.0 (see LICENSES/LICENSE.txt)

Find where your licensed volume goes, and cut it with reductions that keep
your data intact, without an agent, an external service or search-time
decoding.

The app reads samples of your events and runs a library of reduction rules
on them inside the search. For each rule it shows the bytes and projected
GB per day it would save, checks that JSON stays valid and XML keeps its
structure, compares every extracted field before and after (field parity),
and gives you the props.conf SEDCMD setting to apply. Nothing in your data
is changed by the app itself.

Because the rules run as ordinary index-time settings, searches, alerts,
data models, tstats and Enterprise Security work unchanged on reduced
events, and the data stays readable if you remove the app.

Rules in 1.0.0
--------------
  Rule                    Safety    Applies to
  ----------------------  --------  ------------------------------------
  json_whitespace         lossless  Pretty-printed JSON (line breaks and
                                    indentation between tokens)
  xml_whitespace          lossless  Line breaks and indentation between
                                    XML tags
  windows_xml_namespace   lossless  The constant namespace attribute on
                                    every XmlWinEventLog event
  json_null_members       review    JSON members whose value is null
  json_empty_members      review    JSON members whose value is "", [] or {}
  trailing_whitespace     review    Spaces and tabs at line ends

lossless: the parsed data is identical (same fields, same values).
review:   removes things some searches may rely on (for example a field with
          the value null becomes absent). Check with the field parity panel.

Dashboards
----------
  Volume Overview      licensed GB per day by index and sourcetype
                       (license_usage.log), with a sampled estimate where
                       license_usage.log is not searchable
  Find Opportunities   every rule on a sample of one sourcetype: saving per
                       rule, event formats, whitespace share, largest
                       punct patterns, clusters of similar events
  Preview a Rule       one rule on a sample: savings, structure check, field
                       parity, before/after, configuration to apply
  How to Apply         steps, safety notes and the rule list

Requirements
------------
* Splunk Enterprise 9.0+ or Splunk Cloud Platform.
* Install on search heads only. The app has no inputs, no Python and no
  index-time settings of its own.
* Volume Overview reads license_usage.log in the _internal index; users need
  access to _internal for that panel.

Applying a rule
---------------
Splunk Enterprise: add the props.conf stanza from Preview a Rule to an app of
your own on the instances that first parse the data (heavy forwarders, or
the indexers), then restart or reload them. Only new events are affected.

Splunk Cloud Platform: put the same stanza in a small private app, or create
an Ingest Actions ruleset for the sourcetype with a mask (regular expression
replace) rule using the rule's regex and replacement, and check it in the
Ingest Actions preview.

Licence usage is measured on each event's raw text after index-time SEDCMD
changes, so reductions lower licensed volume and storage. Workload (SVC)
licensing is driven mainly by search, so the saving there is small, but the
rules add no search cost.

Before applying, check that your existing SEDCMD or Ingest Actions masks
still match the reduced text, and use the field parity panel for review
rules. After applying, compare license_usage.log for the sourcetype and re-run
the searches that depend on it.

Support
-------
Community supported: https://github.com/gmalik1342/splunk-addons/issues
Rule ideas and sample events (anonymised) are welcome as issues.

This is an independent community app. It is not affiliated with, developed,
endorsed or supported by Splunk LLC.

Release notes
-------------
1.0.0  Initial release: six reduction rules (three lossless, three review),
       Volume Overview, Find Opportunities, Preview a Rule (structure check,
       field parity, configuration) and How to Apply dashboards.
