# Secrets Hygiene Scanner (secrets_hygiene_scanner)

Free Splunk app that finds credentials exposed in search history, knowledge objects, lookups, stored-secret access and indexed data, with every finding masked. See [docs/Secrets-Hygiene-Scanner.md](../docs/Secrets-Hygiene-Scanner.md) and `package/README.txt`.

```
rules/patterns.json     the secret patterns (single source of truth)
tools/generate.py       builds the shs_patterns lookup and the detect/redact/prefilter macros
tests/test_patterns.py  positives, negatives, prefilter coverage, masking and redaction
tests/test_package.py   no raw or secret text is ever displayed; scheduled scans disabled; packaging
build.sh                check generated files → tests → package → AppInspect (cloud)
```

Test samples are assembled from fragments at runtime. Never commit real or realistic secrets.
