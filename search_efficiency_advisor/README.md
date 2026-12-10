# Search Efficiency Advisor (search_efficiency_advisor)

Free Splunk app that ranks searches by run time and explains which costly SPL patterns and schedule problems they have, and how to fix them. See [docs/Search-Efficiency-Advisor.md](../docs/Search-Efficiency-Advisor.md) and `package/README.txt`.

```
rules/rules.json        the checks (single source of truth)
tools/generate.py       builds the sea_rules lookup and the sea_lint / sea_runtime_findings macros
tests/test_lint.py      Python mirror of sea_lint on real-world SPL (+ lints our own dashboards)
tests/test_package.py   generated files current, names, versions, no join/map/transaction in our searches
build.sh                check generated files → tests → package → AppInspect (cloud)
```
