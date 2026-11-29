"""Format an analysis result for the terminal or as an HTML report."""

import html
import re
from datetime import datetime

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


# ---------- HTML report ----------

# The Content-Security-Policy line tells the browser to run no scripts and load
# nothing from the internet, even if something slipped past html.escape.
HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Phishing Email Analyser report</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; max-width: 900px; margin: 30px auto;
         padding: 0 20px; color: #1f2933; background: #f5f7fa; }}
  h1 {{ font-size: 22px; margin-bottom: 4px; }}
  h2 {{ font-size: 16px; margin: 22px 0 8px; border-bottom: 1px solid #d9e2ec; padding-bottom: 4px; }}
  .email {{ background: #fff; border: 1px solid #d9e2ec; border-radius: 8px;
           padding: 18px 22px; margin: 22px 0; }}
  .badge {{ display: inline-block; padding: 6px 14px; border-radius: 6px;
           font-weight: bold; font-size: 18px; color: #fff; }}
  .HIGH {{ background: #c62828; }} .MEDIUM {{ background: #ef6c00; }} .LOW {{ background: #2e7d32; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 14px; }}
  td, th {{ text-align: left; padding: 5px 8px; border-bottom: 1px solid #eef2f6;
           vertical-align: top; overflow-wrap: anywhere; }}
  th {{ width: 130px; color: #52606d; font-weight: 600; }}
  .points {{ width: 50px; font-weight: bold; overflow-wrap: normal; }}
  .muted {{ color: #7b8794; font-size: 13px; }}
  .action {{ font-weight: 600; }}
</style>
</head>
<body>
<h1>Phishing Email Analyser report</h1>
<p class="muted">Generated {generated}. Links are shown as text only and were never visited.
Attachments were hashed, never opened.</p>
{summary}
{emails}
<p class="muted">{disclaimer}</p>
</body>
</html>
"""


def _e(text, limit=None):
    """Clean text from the email, then escape it so the browser shows it as text.

    Without escaping, a subject like <script>...</script> would run as code
    when the report is opened. That is called cross-site scripting (XSS).
    """
    return html.escape(clean(text, limit))


def _email_html(result):
    """The four parts for one email: verdict, details, evidence, links and attachments."""
    parsed = result["parsed"]
    reputation = result["reputation"]
    url_results = {u["url"]: u for u in reputation["urls"]} if reputation else {}
    file_results = {f["filename"]: f for f in reputation["files"]} if reputation else {}
    verdict = result["verdict"]

    parts = ['<div class="email">',
             # 1. Verdict and score
             f'<span class="badge {verdict}">{verdict} RISK ({result["score"]}/100)</span>',
             f'<p class="action">Recommended action: {html.escape(ACTIONS[verdict])}</p>',
             # 2. Email details
             "<h2>Email details</h2><table>"]
    details = [("File", _e(parsed["file"])),
               ("From", _e(parsed["from"])),
               ("Subject", _e(parsed["subject"])),
               ("Date", _e(parsed["date"])),
               ("Authentication", _e(_auth_line(result["auth"]))),
               ("Sent by", _e(_ip_line(reputation)))]
    parts += [f"<tr><th>{name}</th><td>{value}</td></tr>" for name, value in details]
    parts.append("</table>")

    # 3. Evidence
    parts.append("<h2>Evidence</h2><table>")
    if result["evidence"]:
        parts += [f'<tr><td class="points">+{item["points"]}</td><td>{_e(item["text"])}</td></tr>'
                  for item in result["evidence"]]
    else:
        parts.append("<tr><td>No warning signs found</td></tr>")
    parts.append("</table>")
    if result["notes"]:
        parts.append("<p class='muted'>Notes (no points added):</p><ul class='muted'>")
        parts += [f"<li>{_e(note)}</li>" for note in result["notes"]]
        parts.append("</ul>")

    # 4. Links and attachments (as plain text, never as clickable links)
    links = parsed["links"]
    parts.append(f"<h2>Links found: {len(links)}</h2><table>")
    ordered = sorted(links, key=lambda link: link["url"] not in url_results)
    for link in ordered[:MAX_LINKS_SHOWN]:
        status = _vt_status(url_results.get(link["url"]))
        parts.append(f"<tr><td>{_e(link['url'], 120)}</td><td>{html.escape(status)}</td></tr>")
    if len(links) > MAX_LINKS_SHOWN:
        parts.append(f"<tr><td class='muted'>... and {len(links) - MAX_LINKS_SHOWN} more</td></tr>")
    parts.append("</table>")

    attachments = parsed["attachments"]
    parts.append(f"<h2>Attachments: {len(attachments)}</h2><table>")
    for att in attachments:
        status = _vt_status(file_results.get(att["filename"]))
        parts.append(f"<tr><td>{_e(att['filename'])}<br><span class='muted'>SHA-256: "
                     f"{html.escape(att['sha256'])}</span></td>"
                     f"<td>Hash checked, not opened. {html.escape(status)}</td></tr>")
    parts.append("</table></div>")
    return "\n".join(parts)


def format_html(results):
    """Return a complete HTML page for one or more analysed emails."""
    summary = ""
    if len(results) > 1:
        rows = "".join(
            f'<tr><td><span class="badge {r["verdict"]}" style="font-size:13px">{r["verdict"]}</span></td>'
            f'<td>{r["score"]}/100</td><td>{_e(r["parsed"]["file"])}</td></tr>'
            for r in results)
        summary = f'<div class="email"><h2>Summary: {len(results)} emails</h2><table>{rows}</table></div>'

    return HTML_PAGE.format(
        generated=datetime.now().strftime("%Y-%m-%d %H:%M"),
        summary=summary,
        emails="\n".join(_email_html(r) for r in results),
        disclaimer=html.escape(DISCLAIMER),
    ) 