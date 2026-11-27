"""Format an analysis result for the terminal. (Day 10 adds the HTML report here.)"""

import re

MAX_LINKS_SHOWN = 10
WIDTH = 60

ACTIONS = {
    "HIGH": "Do not click links or open attachments. Escalate to the security team.",
    "MEDIUM": "Treat with caution. Check with the sender through a known contact "
              "method (not a reply) before acting.",
    "LOW": "No strong warning signs found. Use normal judgement.",
}
DISCLAIMER = "This result supports analyst review. It does not prove an email is safe or malicious."

# Control characters (including the ESC that starts terminal colour codes).
# An attacker can hide these in a subject line to mess with the analyst's terminal.
CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def clean(text, limit=None):
    """Make text taken from an email safe and tidy to print."""
    text = CONTROL_RE.sub("", " ".join(str(text or "").split()))
    if limit and len(text) > limit:
        text = text[: limit - 3] + "..."
    return text or "(none)"


def _vt_status(result):
    """Describe one VirusTotal result in plain English."""
    if result is None:
        return "Not looked up"
    status = result["status"]
    if status == "found":
        if result["malicious"]:
            return f"FLAGGED by {result['malicious']} VirusTotal vendor(s)"
        if result["suspicious"]:
            return f"Suspicious to {result['suspicious']} VirusTotal vendor(s)"
        return "Clean on VirusTotal (0 vendors)"
    if status == "not_found":
        return "Not known to VirusTotal"
    return "Not checked (lookup skipped)"


def _auth_line(auth):
    if not auth["present"]:
        return "unknown (no trusted Authentication-Results header)"
    return f"SPF {auth['spf']} | DKIM {auth['dkim']} | DMARC {auth['dmarc']}"


def _ip_line(reputation):
    if reputation is None:
        return "not checked (reputation lookups off)"
    ip = reputation["ip"]
    if ip is None:
        return "not found in the trusted header"
    if ip["status"] == "found":
        return (f"{ip['ip']} ({ip.get('isp') or 'unknown provider'}), "
                f"AbuseIPDB score {ip['score']}%")
    return f"{ip['ip']} - not checked (lookup skipped)"


def format_terminal(result):
    """Return the full terminal report for one analysed email as a string."""
    parsed = result["parsed"]
    reputation = result["reputation"]
    url_results = {u["url"]: u for u in reputation["urls"]} if reputation else {}
    file_results = {f["filename"]: f for f in reputation["files"]} if reputation else {}

    lines = [
        "=" * WIDTH,
        "PHISHING EMAIL ANALYSER",
        f"File:     {clean(parsed['file'])}",
        f"From:     {clean(parsed['from'], 70)}",
        f"Subject:  {clean(parsed['subject'], 70)}",
        f"Auth:     {_auth_line(result['auth'])}",
        f"Sent by:  {_ip_line(reputation)}",
        "",
        f"VERDICT:  {result['verdict']} RISK ({result['score']}/100)",
        "",
        "EVIDENCE",
    ]
    if result["evidence"]:
        for item in result["evidence"]:
            lines.append(f"+{item['points']:02d}  {clean(item['text'])}")
    else:
        lines.append("No warning signs found")

    links = parsed["links"]
    lines += ["", f"LINKS FOUND: {len(links)}"]
    # Show the links that were looked up first, then the rest.
    ordered = sorted(links, key=lambda link: link["url"] not in url_results)
    for link in ordered[:MAX_LINKS_SHOWN]:
        status = _vt_status(url_results.get(link["url"]))
        lines.append(f"{clean(link['url'], 60):<62}{status}")
    if len(links) > MAX_LINKS_SHOWN:
        lines.append(f"... and {len(links) - MAX_LINKS_SHOWN} more")

    attachments = parsed["attachments"]
    lines += ["", f"ATTACHMENTS: {len(attachments)}"]
    for att in attachments:
        status = _vt_status(file_results.get(att["filename"]))
        lines.append(f"{clean(att['filename'], 40):<42}Hash checked, not opened. {status}")

    if result["notes"]:
        lines += ["", "NOTES (nothing here adds points)"]
        lines += [f"- {clean(note)}" for note in result["notes"]]

    lines += ["", "RECOMMENDED ACTION", ACTIONS[result["verdict"]], "", DISCLAIMER]
    return "\n".join(lines)


def format_summary(results):
    """One line per email, for when several emails are analysed at once."""
    lines = ["=" * WIDTH, f"SUMMARY: {len(results)} email(s)", ""]
    for result in results:
        lines.append(f"{result['verdict']:<7} {result['score']:>3}/100  {clean(result['parsed']['file'], 45)}")
    return "\n".join(lines)