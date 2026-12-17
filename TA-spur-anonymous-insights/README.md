# Anonymous Login Insights Add-on for Spur (TA-spur-anonymous-insights)

Matches a Spur data feed against the IP addresses seen in your own logins and changes, keeps only the matches in a
KV Store lookup, and flags logins, password sprays, account sharing and changes made through VPNs, proxies,
residential proxies and Tor. See [docs/Anonymous-Login-Insights-Spur.md](../docs/Anonymous-Login-Insights-Spur.md)
and `package/README.txt`.

UCC add-on (style A). Python package `package/bin/spur_insights/` is Splunk-free and unit tested:

```
client.py     feeds.spur.us client: metadata, streaming download, manual redirects (token never sent to storage host)
watchlist.py  exact IPv4/IPv6 matching and CIDR (IPv6 feed) matching by prefix-length index
records.py    feed record -> flat KV Store row, categories (tor, residential_proxy, proxy, vpn, datacenter)
collector.py  one run: release checkpoint, rescan of new watchlist IPs, streaming match, upsert, retention
kvstore.py    splunklib KV Store wrapper (paged reads, batch saves, stale-row delete)
modinput.py   Spur Feed Match modular input
```

`./build.sh`: tests → ucc-gen build (pure-Python lib only) → package → AppInspect (cloud).
