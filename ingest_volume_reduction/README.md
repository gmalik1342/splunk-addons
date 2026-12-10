# Ingest Volume Reduction Toolkit (ingest_volume_reduction)

Free Splunk app that finds licensed volume by sourcetype and previews lossless reductions on your own events, with structure and field-parity checks and ready-to-apply `SEDCMD` settings. No agent, no Python, no search-time decoding.

See [docs/Ingest-Volume-Reduction-Toolkit.md](../docs/Ingest-Volume-Reduction-Toolkit.md) and `package/README.txt`.

```
rules/rules.json        single source of truth for the reduction rules
tools/generate.py       builds package/lookups/vrt_rules.csv and the rule macros (--check in CI)
package/                the app (dashboards, macros, lookup)
tests/test_rules.py     runs every rule on fixtures; lossless rules must keep parsed JSON/XML identical
tests/test_package.py   generated files current, names/versions, dashboards use known macros
build.sh                check generated files → tests → package → AppInspect (cloud)
```

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
./build.sh   # dist/ingest_volume_reduction-1.0.0.tar.gz + dist/appinspect_report.json
```
