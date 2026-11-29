"""Turn the findings from every check into a risk score and a verdict.

Every point added has a written reason: the finding's own text.
To tune the score, change the numbers in POINTS. No detection code needs to change.
"""

# How many points each kind of finding adds. The keys are the codes the checks use.
POINTS = {
    # Authentication
    "dmarc_fail": 25,
    "spf_fail": 15,
    "spf_softfail": 10,
    "dkim_fail": 15,
    "no_dmarc": 10,
    "no_auth_header": 10,
    "compauth_fail": 15,
    "no_spf": 5,
    "no_dkim": 5,
    # Sender
    "sender_lookalike": 30,
    "display_name_impersonation": 25,
    "reply_to_mismatch": 20,
    "from_missing": 15,
    "return_path_mismatch": 5,
    # Links, wording and attachment names
    "link_lookalike": 25,
    "link_lookalike_verified_sender": 5,
    "link_at_trick": 20,
    "link_text_mismatch": 15,
    "link_raw_ip": 15,
    "link_shortener": 10,
    "urgent_subject": 5,
    "pressure_body": 5,
    "risky_attachment": 30,
    # Reputation
    "vt_attachment_malicious": 40,
    "vt_link_malicious": 30,
    "abuse_ip_high": 15,
    "vt_link_suspicious": 10,
}

MAX_SCORE = 100
LOW_MAX = 24      # 0-24 is LOW
MEDIUM_MAX = 59   # 25-59 is MEDIUM, 60 and above is HIGH


def verdict_for(score):
    """Turn a number into LOW, MEDIUM or HIGH."""
    if score <= LOW_MAX:
        return "LOW"
    if score <= MEDIUM_MAX:
        return "MEDIUM"
    return "HIGH"


def score_email(findings, notes=None):
    """Add up the points for a list of findings.

    `findings` is every {"code", "text"} finding from all the checks.
    `notes` are things that were skipped or not checked. They add no points,
    but are passed through so the analyst can see what is missing.

    Each code is counted once, so three bad links don't triple the score.
    """
    evidence = []
    counted = set()
    warnings = []

    for finding in findings:
        code, text = finding["code"], finding["text"]

        if code not in POINTS:
            # A typo in a code must never be silently ignored.
            points = 0
            warnings.append(f"No points set for code '{code}' in scoring.POINTS")
        elif code in counted:
            points = 0
            text += " (same type already counted)"
        else:
            points = POINTS[code]
            counted.add(code)

        evidence.append({"code": code, "points": points, "text": text})

    # Biggest reasons first, so the analyst reads the most important ones.
    evidence.sort(key=lambda item: item["points"], reverse=True)

    total = min(sum(item["points"] for item in evidence), MAX_SCORE)
    return {
        "score": total,
        "verdict": verdict_for(total),
        "evidence": evidence,
        "notes": list(notes or []) + warnings,
    }