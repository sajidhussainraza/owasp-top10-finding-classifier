![OWASP Top 10 Finding Classifier banner](assets/banner.png)

# OWASP Top 10 Finding Classifier

Classifies free-text web application findings into OWASP Top 10 2021 categories (A01-A10) using transparent keyword rules, and reports category distribution for VAPT report summaries. Unmatched findings are returned for manual review, never guessed silently.

![Cyber Legends logo](assets/cyber-legends-logo.png)

**Cyber Legends** - Imagin The Possibility - https://cyberlegends.org - info@cyberlegends.org
Author: Sajid Hussain Raza, Co-founder and Director, Cyber Legends, Lahore.
Domain: VAPT | Topics: `owasp` `vapt` `web-security` `classification` `penetration-testing` `python`

## Sample output chart

![Sample chart](assets/chart.png)

## Quick start

No dependencies. Python 3.9+.

```bash
git clone https://github.com/sajidhussainraza/owasp-top10-finding-classifier.git
cd owasp-top10-finding-classifier
python3 src/owasp_top10_finding_classifier/cli.py --demo
python3 src/owasp_top10_finding_classifier/cli.py examples/sample.json --output report.json
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Input format

See `examples/sample.json`. The CLI accepts a JSON file in that shape and prints a JSON report. Use `--output report.json` to save it for audit evidence or GRC tooling.

## Standards mapping

- **OWASP Top 10 2021** - A01-A10 categories
- **OWASP ASVS** - Verification requirements by category
- **CWE** - Weakness taxonomy cross-reference
- **ISO/IEC 27001:2022 A.8.26** - Application security requirements

Full table: [docs/standards-mapping.md](docs/standards-mapping.md)

## Why this exists

Security, GRC and audit teams repeat this analysis in spreadsheets before every assessment. This tool makes it repeatable, testable and evidence-friendly: same input, same output, every time.

## Responsible use

Use only on systems and data you own or are authorized to assess. This tool performs no scanning and makes no network calls. Outputs support professional judgement; they do not replace a certified auditor, assessor or legal advice.

## License

MIT - see [LICENSE](LICENSE). Security reports: [SECURITY.md](SECURITY.md).
