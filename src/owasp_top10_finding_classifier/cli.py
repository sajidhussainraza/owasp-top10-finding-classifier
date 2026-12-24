"""CLI for OWASP Top 10 Finding Classifier."""
import argparse, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from owasp_top10_finding_classifier.core import analyze

DEMO = json.loads('[{"id": "F1", "title": "SQL injection in search parameter"}, {"id": "F2", "title": "Broken access control allows IDOR on invoices"}, {"id": "F3", "title": "Verbose error messages and directory listing enabled"}, {"id": "F4", "title": "Weak password policy, no MFA on admin login"}]')

def main(argv=None):
    ap = argparse.ArgumentParser(description="OWASP Top 10 Finding Classifier - Cyber Legends")
    ap.add_argument("input", nargs="?", help="JSON input file (see examples/sample.json)")
    ap.add_argument("--demo", action="store_true", help="run with built-in demo data")
    ap.add_argument("--output", help="write JSON report to this file")
    args = ap.parse_args(argv)
    data = DEMO if (args.demo or not args.input) else json.loads(Path(args.input).read_text(encoding="utf-8"))
    text = json.dumps(analyze(data), indent=2)
    print(text)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
