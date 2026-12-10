Secrets Hygiene Scanner
=======================
Author:  Gaurav Malik
Version: 1.0.0
License: Apache License 2.0 (see LICENSES/LICENSE.txt)

Find credentials exposed in Splunk, both in Splunk itself and in your data.
Every finding is masked: the app never displays a secret or a raw event.

Inside Splunk (what other scanners do not cover)
  Search History        passwords, tokens and keys typed into searches
                        (pass=, Authorization headers, keys in curl or rest
                        calls). They stay in the _audit index for its whole
                        retention. Shown with the search text redacted.
  Knowledge Objects     secrets in saved searches and alerts (including alert
                        action settings such as webhook URLs), macros and
                        dashboards
  Lookups               credential-like column names and secrets in the
                        values of any CSV lookup or KV Store collection
  Access to Stored      roles that can read every secret in Splunk's
  Secrets               credential store (list_storage_passwords or
                        admin_all_objects), with their users

In your indexed data
  Index Scan            on-demand scan of chosen indexes and time range.
                        Fast scan: distinctive patterns only. Deep scan:
                        also passwords in URLs and password=/token= values.
  Monitoring            two optional scheduled scans (hourly index scan of
                        the shs_monitored_indexes macro, daily search history
                        scan), disabled at install. They write masked
                        findings to the summary index.

Patterns in 1.0.0
-----------------
High confidence: private key blocks, AWS access key IDs, GitHub tokens,
Slack tokens and webhook URLs, Google API keys, Stripe live keys, Azure
storage account keys, JSON Web Tokens, passwords in URLs.
Medium confidence: Authorization headers with a credential, and
password/secret/api_key/token assignments (placeholders such as ********,
$VAR, %VAR%, <your-password> and REDACTED are ignored).

How it works
------------
Pure SPL: no Python, no inputs, no index of its own. Each scan first
searches for index terms that every match contains (for example AKIA*, xox*,
"PRIVATE KEY"), then confirms with the pattern's regular expression. Matches
are shown as their first four characters and length; search text is shown
with each match replaced by [REDACTED:<pattern>].

Reusable macros:
  `shs_detect(<field>)`  adds shs_findings, shs_masked and shs_confidence
  `shs_redact(<field>)`  replaces each match in the field with [REDACTED:..]
  `shs_prefilter` / `shs_prefilter_narrow`   index terms for deep/fast scans

Exceptions
----------
Add known false positives to the shs_exceptions.csv lookup (pattern_id,
location, reason; * wildcards allowed). See the Patterns and Exceptions page
for the location formats.

Requirements
------------
* Splunk Enterprise 9.0+ or Splunk Cloud Platform. Install on search heads.
* Pages read _audit, REST endpoints (saved searches, macros, views, lookups,
  roles, users) and the indexes you choose: use an admin or sc_admin role.
  Results are limited to what the running user may see.
* The scheduled scans write to the summary index (change the collect index in
  the saved searches if you prefer another).

What to do with a finding
-------------------------
1. Rotate the credential: it has been exposed.
2. Fix the source: stop logging it, move it to the credential store, or mask
   it before indexing (SEDCMD or Ingest Actions).
3. Restrict access to the index (or _audit) until the data ages out, or
   hide indexed events with the delete command (can_delete role).

Support
-------
Community supported: https://github.com/gmalik1342/splunk-addons/issues
New pattern ideas (with fake examples, never real secrets) are welcome.

This is an independent community app. It is not affiliated with, developed,
endorsed or supported by Splunk LLC.

Release notes
-------------
1.0.0  Initial release: 12 patterns; Search History, Knowledge Objects,
       Lookups, Access to Stored Secrets, Index Scan, Monitoring and
       Patterns and Exceptions dashboards; two disabled scheduled scans.
