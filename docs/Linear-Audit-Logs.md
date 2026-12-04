# Audit Logs Add-on for Linear

| | |
|---|---|
| App ID | `TA-linear-audit-logs` |
| Version | 1.0.0 |
| Author | Gaurav Malik |
| Sourcetype | `linear:audit` |
| Input type | `linear_audit_logs` |
| CIM | Authentication, Change |
| Splunk | Enterprise 9.0+, Splunk Cloud Platform |
| Source | [`TA-linear-audit-logs`](../TA-linear-audit-logs) |

Collects the [Linear audit log](https://linear.app/docs/audit-log): sign-ins, members and roles, teams, API keys, OAuth applications, webhooks, integrations and security settings. Audit logs need a Linear **Enterprise** plan, and only **workspace owners** can read them. Linear keeps entries for 90 days.

## Setup

1. In Linear, as a workspace owner, create a personal API key (Settings > Account > Security & access). If you restrict its permissions, include Admin.
2. **Configuration > Accounts > Add**: a name and the API key. The key is tested on save.
3. **Inputs > Create New Input**: interval (default 300 s), index, optional start time (default 24 h back, never more than 90 days), ingestion delay (default 120 s), optional types (e.g. `login, userJoinedTeam`).

## How it collects

- GraphQL query `auditEntries` on `https://api.linear.app/graphql`, filtered by `createdAt` in windows of up to 6 hours, 250 entries per page, cursor paging.
- Re-reads the last 10 minutes each run and skips entries already collected (by `id`).
- Spaces requests 1.5 s apart (Linear allows 2,500 requests per hour per API key) and honours `Retry-After` on rate limits.
- Checkpoint in the KV Store collection `ta_linear_audit_logs_checkpoints`, key `linear_audit_logs__<input name>`.

## Data and CIM

Events keep Linear's fields: `id`, `type`, `createdAt`, `actor.*`, `ip`, `countryCode`, `metadata.*`, `requestInformation.*`, `organization.*`.

Linear's types are camelCase action names (`login`, `userJoinedTeam`, `webhookCreated`); the add-on classifies them by name into `linear_category`:

| linear_category | Rule | Eventtype → tags |
|---|---|---|
| `authentication` | `login` / `signIn` in the name (not login-method settings) | `linear_audit_authentication` → authentication |
| `change` | a change verb in the name (`Created`, `Joined`, `Revoked`, `Changed`, …) | `linear_audit_change` → change; plus `linear_audit_account_change` → change, account for user/role/key/SSO/security types |
| `activity` | everything else (logout, exports) | `linear_audit` only |

Normalised fields: `user`, `src_user`, `user_id`, `user_name`, `src`, `src_ip`, `src_country`, `dest`, `vendor_account`, `action`, `status`, `change_type`, `signature`, `object`, `object_id`, `object_category`, `http_user_agent`, `authentication_method`, `vendor_product`.

## Release notes

- **1.0.0**: initial release.
