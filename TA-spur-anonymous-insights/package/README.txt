Anonymous Login Insights Add-on for Spur
========================================
Author:  Gaurav Malik
Version: 1.0.0
License: Apache License 2.0 (see LICENSES/LICENSE.txt)

Who in your organisation logs in, sprays passwords or makes changes through a
VPN, proxy, residential proxy or Tor? This add-on answers that from your own
Spur data feed, without indexing the feed.

How it works
  1. The "Spur - Build watchlist" search (hourly, enabled) collects the public
     source IPs of logins and changes from the CIM Authentication and Change
     data models into the spurai_watchlist KV Store lookup.
  2. The Spur Feed Match input downloads each feed release (Anonymous,
     Anonymous +Residential, their IPv6 feeds, or the 5-minute Realtime feed),
     streams it without writing it to disk, and keeps only the IPs on the
     watchlist in the spurai_ip_context KV Store lookup, with the service
     (operator), category (vpn, proxy, residential_proxy, tor, datacenter),
     risks, network and location. IPs added after a release was processed are
     checked against it on the next interval. Rows not refreshed within the
     retention period are removed.
  3. Detections and dashboards join your logins and changes to that lookup.

Spur feeds hold millions of IPs a day; only the few that appear in your own
data are stored, so licence use is a few small events per release.

Detections
  Login through an anonymising service (score by category), password spray
  and brute force from an anonymising IP, an account used through several
  anonymising services, changes made from an anonymising IP, and a user's
  first anonymised login in 30 days. Scores add up per user or source IP.

Dashboards
  Overview, Detections, Anonymised Logins, IP Lookup, Setup and Status.
  Macro spurai_enrich(<ip field>) adds spur_* fields to any search.

Requirements
  A Spur data feed subscription and an API token with feed permission.
  The Splunk Common Information Model add-on with Authentication (and
  Change) data mapped. Splunk Enterprise 9.0+ or Splunk Cloud.

Installation
  Install on the search head. Configuration > Accounts: add the token.
  Inputs: one Spur Feed Match input per feed. Set the spurai_index macro to
  the input's index. See Setup and Status.

Sourcetypes
  spurai:run    one summary per processed release or rescan
  spurai:match  one event per matched IP per release (optional)

Support
  Community supported: https://github.com/gmalik1342/splunk-addons/issues
  Not affiliated with Spur Intelligence Corp.

Release notes
  1.0.0  First release.
