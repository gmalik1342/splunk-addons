Behavioural Hunting Toolkit
===========================
Author:  Gaurav Malik
Version: 1.0.0
License: Apache License 2.0 (see LICENSES/LICENSE.txt)

Behaviour-based threat hunting that works on any data mapped to the Splunk
Common Information Model. Instead of one alert per indicator, each hunt scores
what it finds, and Hunting Leads adds the scores up per host, source and
account, so the entities showing several different kinds of suspicious
behaviour rise to the top.

Hunts
  Authentication Attacks   brute force, password spray and distributed brute
                           force in one search, with a plain-English reason
                           and the accounts that logged in successfully
                           afterwards (Authentication data model: Windows,
                           VPN, Okta, Entra ID, Linux, web apps)
  Beaconing                sources contacting a destination at very regular
                           intervals, measured by the coefficient of
                           variation of the gaps so jittered and slow beacons
                           are caught too (Web or Network_Traffic)
  Suspicious Processes     every process start scored against 21 indicators:
                           encoded or obfuscated PowerShell, download
                           cradles, credential dumping, Defender tampering,
                           log clearing, shadow copy deletion, persistence,
                           web servers or Office starting shells, and more,
                           each mapped to MITRE ATT&CK (Endpoint.Processes)
  Look-alike and Rare      names imitating Windows binaries (svch0st.exe,
  Binaries                 scvhost.exe, svchosts.exe), known binaries running
                           from the wrong folder, and process paths seen on
                           very few hosts

Also
  Hunting Leads            ranked hosts, sources and accounts from the
                           scheduled hunts
  Tuning                   thresholds (macros) and three allowlists with
                           wildcards
  Indicators               every indicator, score and ATT&CK technique
  Setup and Data           data model readiness and scheduled hunt status

Requirements
  Splunk Enterprise or Splunk Cloud, the Splunk Common Information Model
  add-on, and CIM-mapped data. Process hunts need command lines (Sysmon
  event 1, an EDR add-on, or Windows 4688 with command-line auditing).
  Enterprise Security is not required.

Install on search heads only. No inputs, no indexes, no Python, no
JavaScript. The five scheduled hunts are disabled at install; they write
findings (never raw events) to the summary index.

Getting started
  1. Open Setup and Data and check every data model you need shows Ready.
  2. Run each hunt page over a day of data and add known scanners, gateways,
     update servers and admin tools to the allowlists on Tuning.
  3. Enable the scheduled hunts in Settings > Searches, reports, and alerts.
  4. Work the list on Hunting Leads.
  For large environments, accelerate the data models and set the
  bht_summariesonly macro to summariesonly=true.

Credits
  The detection logic is original. Some ideas were inspired by public
  community work on behavioural hunting in SPL, notably by Alex Teixeira
  (spl.ninja).

Support
  Community supported: https://github.com/gmalik1342/splunk-addons/issues

Release notes
  1.0.0  First release.
