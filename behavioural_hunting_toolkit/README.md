# Behavioural Hunting Toolkit (behavioural_hunting_toolkit)

Free Splunk app for behaviour-based threat hunting on any CIM-mapped data: brute force and password spray, beaconing, scored suspicious processes, look-alike and misplaced Windows binaries, ranked into one list of hunting leads. See [docs/Behavioural-Hunting-Toolkit.md](../docs/Behavioural-Hunting-Toolkit.md) and `package/README.txt`.

```
rules/indicators.json      process indicators: regex, parent/child and computed, with scores and ATT&CK IDs
rules/known_binaries.json  Windows binaries attackers imitate, and the folders they belong in
tools/static_macros.conf   hand-written macros (hunts, thresholds, allowlists, leads)
tools/generate.py          builds the lookups and bht_score_process(3) / bht_lookalike(1) into package/
tools/make_icons.py        draws the app icons
tests/test_rules.py        positive/negative samples per indicator, benign baselines, look-alike cases
tests/test_package.py      generated files current, macros and dashboards well formed, cloud-safe package
build.sh                   check generated files → tests → package → AppInspect (cloud)
```

Attack samples in the tests are assembled from fragments and are not runnable.
