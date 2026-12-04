# Audit Logs Add-on for Linear (TA-linear-audit-logs)

| | |
|---|---|
| App ID | `TA-linear-audit-logs` |
| Title | Audit Logs Add-on for Linear |
| Author | Gaurav Malik |
| Version | 1.0.0 |
| License | Apache-2.0 |
| Framework | Splunk UCC (`ucc-gen`), splunktaucclib, solnlib, splunk-sdk 2.1.x (Python 3.9 / 3.13) |

Collects the [Linear audit log](https://linear.app/docs/audit-log) (Enterprise; workspace owners only) from
Linear's GraphQL API (`https://api.linear.app/graphql`, query `auditEntries`).

- Auth: personal API key as `Authorization: <key>` (OAuth tokens as `Bearer <token>`).
- Filter: `createdAt: {gte, lt}` per half-open window, optional `type: {in: [...]}`.
- Paging: `first` ≤ 250, `pageInfo.endCursor` / `hasNextPage`.
- Rate limits (API key): 2,500 requests and 3,000,000 complexity points per hour; HTTP 429 with
  `extensions.code = RATELIMITED` and `Retry-After`. The client spaces requests 1.5 s apart.
- Retention: 90 days.

Sourcetype `linear:audit`; input type `linear_audit_logs`; REST root `TA_linear_audit_logs`.

The query fields were checked against Linear's published GraphQL schema
(`packages/sdk/src/schema.graphql` in `linear/linear`, December 2026).

## Layout

```
globalConfig.json                     UCC: account (API key), proxy, logging, input (start, delay, types)
package/
  bin/linear_audit/client.py          GraphQL query, auth header, retries/pacing, error hints, HTTPS only
  bin/linear_audit/collector.py       ≤6 h windows, 10 min overlap, id dedupe, 90-day floor
  bin/linear_audit/modinput.py        splunklib Script + solnlib config/logging/KV Store checkpoint
  bin/linear_audit_logs.py            modular input entry point
  bin/linear_account_handler.py       validates the key on account save
  default/ props, eventtypes, tags    type-name patterns → CIM Authentication + Change (+account)
tests/test_linear_audit.py            fake Linear API, GraphQL errors, and an SPL EVAL emulator for the CIM mapping
build.sh                              test → ucc-gen build → package → AppInspect (cloud)
```

## Build

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
./build.sh        # dist/TA-linear-audit-logs-1.0.0.tar.gz + dist/appinspect_report.json
```

## Before publishing: check against a real workspace

- Run `query { auditEntryTypes { type description } }` and check that sign-in and change types are classified
  as expected (`sourcetype=linear:audit | stats count BY type linear_category action`).
- The keys inside `requestInformation` (user agent, auth method) aren't documented; the add-on tries
  `userAgent`/`user_agent` and `authMethod`/`authenticationMethod`/`authType`.
- Confirm which API key permission is needed if the key is restricted (Admin is assumed).
