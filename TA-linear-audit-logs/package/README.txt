Audit Logs Add-on for Linear
============================
Author:  Gaurav Malik
Version: 1.0.0
License: Apache License 2.0 (see LICENSES/LICENSE.txt)

Collects the Linear workspace audit log into Splunk: sign-ins, members and
roles, teams, API keys, OAuth applications, webhooks, integrations and
security settings. Entries are mapped to the CIM Authentication and Change
data models.

  Sourcetype    Input type          CIM
  ------------  ------------------  ------------------------------------------
  linear:audit  linear_audit_logs   Authentication (sign-ins), Change (member,
                                    role, API key, OAuth, SSO and security
                                    changes are also tagged account)

Requirements
------------
* Splunk Enterprise 9.0+ or Splunk Cloud Platform (Python 3.9 or 3.13).
* A Linear Enterprise plan. Only workspace owners can read the audit log.
* A Linear personal API key created by a workspace owner
  (Settings > Account > Security & access > Personal API keys). If you
  restrict the key's permissions, include Admin.
* Outbound HTTPS to api.linear.app (directly or through a proxy).

Where to install
----------------
  Heavy forwarder or IDM (runs the input)   Yes
  Search heads                              Yes (field extractions, CIM)
  Indexers                                  Not required
Splunk Cloud: install from the app browser and configure the input there
(or on an IDM / heavy forwarder).

Setup
-----
1. Configuration > Accounts > Add: a name and the API key. The key is
   tested when you save, and stored encrypted.
2. Optional: Configuration > Proxy, Configuration > Logging.
3. Inputs > Create New Input > Linear Audit Log:
     Interval          how often to poll, in seconds (default 300)
     Index             your security / audit index
     Start Time (UTC)  first run only; default 24 hours back. Linear keeps
                       audit entries for 90 days, so older start times begin
                       at the 90-day limit.
     Ingestion Delay   seconds to stay behind real time (default 120)
     Types             optional comma-separated audit entry types, e.g.
                       login, userJoinedTeam, webhookCreated

How collection works
--------------------
The input queries auditEntries in Linear's GraphQL API in time windows of up
to 6 hours (filter createdAt >= start and < end, 250 entries per page,
cursor paging). Each run re-reads the last 10 minutes and skips entries
already collected (by entry id), so late entries are neither missed nor
duplicated. The checkpoint (KV Store collection
ta_linear_audit_logs_checkpoints) advances after each completed window.
Requests are spaced 1.5 seconds apart to stay inside Linear's 2,500
requests/hour limit for API keys; rate-limit responses are retried after
the Retry-After time.

Data and CIM
------------
One event per audit entry, in Linear's format: id, type, createdAt, actor
(id, name, displayName, email), ip, countryCode, metadata (depends on the
type), requestInformation, organization (id, name, urlKey).
Linear's action types are camelCase identifiers (login, userJoinedTeam,
webhookCreated, ...); the full list comes from Linear's auditEntryTypes
query and grows over time. The add-on classifies them by name:
  linear_category = authentication   sign-ins (login, *Login*, signIn ...)
                    change           a change verb in the name (teamCreated,
                                     userJoinedTeam, apiKeyRevoked ...)
                    activity         anything else (logout, exports ...)
Normalised fields: user, src_user, user_id, user_name, src, src_ip,
src_country, dest (workspace), vendor_account, app, signature, command,
action, status, change_type, object, object_id, object_category,
http_user_agent, authentication_method, vendor_product.
Eventtypes: linear_audit, linear_audit_authentication (tag authentication),
linear_audit_change (tag change), linear_audit_account_change (tags change,
account).

Example searches
----------------
  sourcetype=linear:audit | stats count BY type linear_category
  sourcetype=linear:audit linear_category=authentication
  | stats count values(src_country) BY user
  | datamodel Change All_Changes search | search sourcetype=linear:audit

Troubleshooting
---------------
Logs: index=_internal source=*ta_linear_audit_logs*
Account save fails:
  * "check the API key": the key is wrong or revoked.
  * "workspace owner": the workspace is not on Enterprise, the key's creator
    is not a workspace owner, or the key lacks Admin permission.
No events: check the input is enabled and the index; the ingestion delay
means the newest 2 minutes arrive on the next run.
Re-collect: clone the input under a new name, or delete the record
linear_audit_logs__<input name> from the checkpoint collection.

Support
-------
Community supported: https://github.com/gmalik1342/splunk-addons/issues
This is a community add-on. It is not built, endorsed or supported by Linear
Orbit, Inc. or Splunk LLC. Linear is a trademark of Linear Orbit, Inc.

Release notes
-------------
1.0.0  Initial release: linear_audit_logs input for the Linear audit log
       (GraphQL auditEntries, time windows with overlap and de-duplication,
       rate-limit pacing); CIM Authentication and Change mapping.
