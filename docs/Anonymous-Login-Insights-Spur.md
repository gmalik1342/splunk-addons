# Anonymous Login Insights Add-on for Spur

UCC add-on (`TA-spur-anonymous-insights`) that answers "who logs in or makes changes through a VPN, proxy,
residential proxy or Tor?" from your own Spur data feed, without indexing the feed.

## Why not index the feed

Spur's feeds are about 7 million (Anonymous) to 22 million (Anonymous +Residential) records a day. Spur's official app
indexes them; this add-on keeps only the IPs that appear in your own data, in a KV Store lookup, so licence use is
close to zero and lookups stay fast.

## Flow

1. **Spur - Build watchlist** (hourly, enabled): public source IPs from the CIM Authentication and Change data models →
   KV Store `spurai_watchlist` (`ip`, `last_seen`, `first_added`, `source`). Extend `spurai_watch_sources` for more.
2. **Spur Feed Match input** (search head): `GET feeds.spur.us/v2/<feed>/latest` → if a new release, stream
   `/v2/<feed family>/<location>` (gzip NDJSON, never written to disk), regex-prefilter `"ip"`/`"network"`, parse
   only matching lines, upsert `spurai_ip_context` (`_key` = IP, keeps `first_seen`), delete this feed's rows not
   refreshed within the retention period. If the release is unchanged but the watchlist gained IPs since the last
   scan, the release is re-read for just those IPs (option *Check new IPs between releases*).
3. Detections and dashboards join Authentication/Change to the lookup via `spurai_enrich(<ip field>)`.

Feeds: `anonymous`, `anonymous-ipv6`, `anonymous-residential`, `anonymous-residential-ipv6`,
`anonymous-residential/realtime` (5-minute files; interval 300). IPv6 feeds carry `network` (CIDR) and are matched by
prefix.

## Detections (scores)

| Detection | Score |
|---|---|
| Login through an anonymising service | residential proxy / Tor 8, proxy 6, VPN 5, other 4 |
| Password spray / brute force from an anonymising IP | 7 |
| Account used through several anonymising services or IPs | 6 |
| Change made from an anonymising IP | 7 |
| First anonymised login in 30 days | 5 |

Ranked per user / source IP (`spurai_rank`); optional feed into the Behavioural Hunting Toolkit's Hunting Leads.

## Release notes

* **1.0.0** – First release.
