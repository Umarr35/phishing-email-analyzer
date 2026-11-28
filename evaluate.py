"""Measure how accurate the analyser is on a labelled test set.

The folder an email is in is its label:
    test-set/phishing/*.eml   should be flagged
    test-set/legit/*.eml      should not be flagged

"Flagged" means a MEDIUM or HIGH verdict.

Usage:
    python evaluate.py C:\\Users\\asus\\Documents\\test-set --offline
    python evaluate.py C:\\Users\\asus\\Documents\\test-set --label baseline
"""

import argparse
import csv
import sys
from datetime import datetime
from pathlib import Path

from analyze import analyse_file
from analyzer.report import clean

LABELS = ("phishing", "legit")
VERDICTS = ("LOW", "MEDIUM", "HIGH")


def evaluate(test_set, use_reputation):
    """Analyse every email in the test set. Returns one row per email."""
    rows = []
    for label in LABELS:
        for path in sorted((test_set / label).glob("*.eml")):
            print(f"  {label:<9} {path.name[:60]}", flush=True)
            try:
                result = analyse_file(path, use_reputation=use_reputation)
            except Exception as error:  # Note it and carry on with the rest.
                print(f"     could not analyse: {error}")
                continue
            flagged = result["verdict"] in ("MEDIUM", "HIGH")
            rows.append({
                "label": label,
                "file": path.name,
                "verdict": result["verdict"],
                "score": result["score"],
                "flagged": flagged,
                "correct": flagged == (label == "phishing"),
                "reasons": "; ".join(f"+{e['points']} {e['code']}"
                                     for e in result["evidence"] if e["points"]),
            })
    return rows


def percent(part, whole):
    return f"{100 * part / whole:.0f}%" if whole else "n/a"


def summarise(rows):
    """Print the numbers that go in the README and the CV bullet."""
    phishing = [r for r in rows if r["label"] == "phishing"]
    legit = [r for r in rows if r["label"] == "legit"]
    caught = sum(r["flagged"] for r in phishing)
    false_alarms = sum(r["flagged"] for r in legit)
    correct = sum(r["correct"] for r in rows)

    print("\n" + "=" * 60)
    print("RESULTS")
    print(f"Emails tested:       {len(rows)}  ({len(phishing)} phishing, {len(legit)} legit)")
    print(f"Phishing caught:     {caught} of {len(phishing)}  ({percent(caught, len(phishing))})")
    print(f"Phishing missed:     {len(phishing) - caught}")
    print(f"False positives:     {false_alarms} of {len(legit)}  ({percent(false_alarms, len(legit))})")
    print(f"Overall correct:     {correct} of {len(rows)}  ({percent(correct, len(rows))})")

    print("\nVerdicts by label")
    print(f"{'':<10}" + "".join(f"{v:>8}" for v in VERDICTS))
    for label, group in (("phishing", phishing), ("legit", legit)):
        counts = [sum(r["verdict"] == v for r in group) for v in VERDICTS]
        print(f"{label:<10}" + "".join(f"{c:>8}" for c in counts))

    missed = [r for r in phishing if not r["flagged"]]
    if missed:
        print("\nMISSED PHISHING (scored LOW)")
        for r in missed:
            print(f"  {r['score']:>3}  {clean(r['file'], 45):<47} {r['reasons'] or '(no findings)'}")

    wrong = [r for r in legit if r["flagged"]]
    if wrong:
        print("\nFALSE POSITIVES (real emails flagged)")
        for r in wrong:
            print(f"  {r['score']:>3}  {clean(r['file'], 45):<47} {r['reasons']}")


def save_csv(rows, test_set, run_label):
    """Save every result next to the test set (not in the repo: file names are private)."""
    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    path = test_set / f"results-{run_label}-{stamp}.csv"
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"\nFull results saved to {path}")


def main():
    parser = argparse.ArgumentParser(description="Measure the analyser on a labelled test set.")
    parser.add_argument("test_set", help="folder containing phishing/ and legit/ subfolders")
    parser.add_argument("--offline", action="store_true", help="skip VirusTotal and AbuseIPDB")
    parser.add_argument("--label", default="run", help="name for this run, e.g. baseline")
    args = parser.parse_args()
    sys.stdout.reconfigure(errors="replace")

    test_set = Path(args.test_set)
    missing = [label for label in LABELS if not (test_set / label).is_dir()]
    if missing:
        print(f"Missing folder(s): {', '.join(missing)} inside {test_set}")
        return 1

    print(f"Analysing test set in {test_set} ...")
    rows = evaluate(test_set, use_reputation=not args.offline)
    if not rows:
        print("No .eml files found.")
        return 1
    summarise(rows)
    save_csv(rows, test_set, args.label)
    return 0


if __name__ == "__main__":
    sys.exit(main())