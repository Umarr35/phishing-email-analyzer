"""Phishing Email Analyser: the one command that runs every check.

Usage:
    python analyze.py email.eml
    python analyze.py email1.eml email2.eml
    python analyze.py C:\\path\\to\\folder        (every .eml in the folder)
    python analyze.py email.eml --offline       (skip VirusTotal and AbuseIPDB)
    python analyze.py email.eml --report report.html   (also save an HTML report)
"""

import argparse
import sys
from pathlib import Path

from analyzer.auth_checks import auth_findings, parse_auth_results
from analyzer.content_checks import (adjust_for_verified_brand, check_attachments,
                                     check_links, check_wording)
from analyzer.parser import parse_email
from analyzer.reputation import check_reputation
from analyzer.report import format_html, format_summary, format_terminal
from analyzer.scoring import score_email
from analyzer.sender_checks import check_sender


def analyse_parsed(parsed, use_reputation=True):
    """Run every check on an already-parsed email and score it.

    Kept separate from reading the file so tests can pass in a fake email.
    """
    auth = parse_auth_results(parsed["auth_results"])

    findings = []
    findings += auth_findings(auth)
    findings += check_sender(parsed)["findings"]
    findings += check_links(parsed["links"])["findings"]
    findings += check_wording(parsed["subject"], parsed["body"])["findings"]
    findings += check_attachments(parsed["attachments"])["findings"]

    notes = []
    reputation = None
    if use_reputation:
        reputation = check_reputation(parsed)
        findings += reputation["findings"]
        notes += reputation["notes"]
    else:
        notes.append("Reputation lookups turned off (--offline)")

    findings = adjust_for_verified_brand(findings, auth)
    result = score_email(findings, notes)
    result.update({"parsed": parsed, "auth": auth, "reputation": reputation})
    return result


def analyse_file(path, use_reputation=True):
    """Read one .eml file and analyse it."""
    return analyse_parsed(parse_email(path), use_reputation)


def collect_paths(inputs):
    """Turn the command-line inputs into a list of .eml files."""
    paths = []
    for item in inputs:
        path = Path(item)
        if path.is_dir():
            paths += sorted(path.glob("*.eml"))
        else:
            paths.append(path)
    return paths


def main():
    parser = argparse.ArgumentParser(
        description="Analyse .eml files for phishing signs. Links are never visited "
                    "and attachments are never opened.")
    parser.add_argument("paths", nargs="+", help=".eml file(s) or folder(s) to analyse")
    parser.add_argument("--offline", action="store_true",
                        help="skip VirusTotal and AbuseIPDB lookups")
    parser.add_argument("--report", metavar="FILE",
                        help="also save an HTML report, e.g. report.html")
    args = parser.parse_args()

    # Never crash on an unusual character in a subject line.
    sys.stdout.reconfigure(errors="replace")

    paths = collect_paths(args.paths)
    if not paths:
        print("No .eml files found.")
        return 1

    results, failed = [], 0
    for path in paths:
        if not path.is_file():
            print(f"Skipped {path}: file not found")
            failed += 1
            continue
        print(f"Analysing {path.name}...", flush=True)
        try:
            result = analyse_file(path, use_reputation=not args.offline)
        except Exception as error:  # One broken email shouldn't stop the rest.
            print(f"Skipped {path.name}: could not analyse it ({error})")
            failed += 1
            continue
        results.append(result)
        print(format_terminal(result))
        print()

    if len(results) > 1:
        print(format_summary(results))

    if args.report and results:
        report_path = Path(args.report)
        report_path.write_text(format_html(results), encoding="utf-8")
        print(f"\nHTML report saved to {report_path.resolve()}")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())