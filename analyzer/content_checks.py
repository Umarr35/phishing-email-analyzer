"""Check links, wording and attachment names for common phishing signs.

Links are never visited and attachments are never opened.
"""

import ipaddress
import re
from urllib.parse import urlparse

from analyzer.sender_checks import check_lookalike, registrable_domain

# Services that hide the real destination behind a short link.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly",
}

# Pressure wording common in phishing. Kept specific so normal newsletters
# ("apply now", "join now") don't trigger it.
URGENT_PHRASES = [
    "urgent", "immediately", "account suspended", "account has been suspended",
    "account will be closed", "account will be suspended", "verify your account",
    "verify your identity", "confirm your identity", "confirm your account",
    "unusual activity", "suspicious activity", "unauthorized", "unauthorised",
    "password expires", "password will expire", "action required",
    "final notice", "within 24 hours", "within 48 hours",
    "update your payment", "payment failed", "security alert",
]

# Link text that is itself an address, e.g. "www.paypal.com" or "https://paypal.com/login".
DOMAIN_TEXT_RE = re.compile(
    r"^(?:https?://)?(?:www\.)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]\S*)?$",
    re.IGNORECASE,
)
TAG_RE = re.compile(r"<[^>]+>")

# File types that run code when opened. Real invoices and statements are
# almost never sent like this.
RISKY_EXTENSIONS = {
    "exe", "scr", "com", "pif", "bat", "cmd", "msi", "js", "jse", "vbs",
    "vbe", "wsf", "hta", "ps1", "jar", "lnk", "iso", "img",
}

# Harmless-looking types attackers put in front of a risky one: invoice.pdf.exe
DECOY_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "png", "zip"}


def _host(url):
    """Return the real host a URL goes to, or None if it can't be read."""
    try:
        return (urlparse(url).hostname or "").lower() or None
    except ValueError:
        return None


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _text_domain(text):
    """If the visible link text is an address, return its domain."""
    match = DOMAIN_TEXT_RE.match(text.strip())
    return match.group(1).lower() if match else None


def check_links(links):
    """Look for deceptive links. `links` comes from parser.extract_links."""
    mismatched, ip_links, shortened, at_tricks, lookalikes = [], [], [], [], []
    checked_hosts = set()

    for link in links:
        url = link["url"]
        host = _host(url)
        if not host:
            continue

        if "@" in urlparse(url).netloc:
            at_tricks.append((url, host))

        if _is_ip(host):
            ip_links.append(url)
            continue

        if host in SHORTENERS or registrable_domain(host) in SHORTENERS:
            shortened.append(url)

        shown = _text_domain(link["text"])
        if shown and registrable_domain(shown) != registrable_domain(host):
            mismatched.append((shown, host))

        if host not in checked_hosts:
            checked_hosts.add(host)
            hit = check_lookalike(host)
            if hit:
                lookalikes.append((host, hit))

    findings = []
    if mismatched:
        shown, real = mismatched[0]
        findings.append({
            "code": "link_text_mismatch",
            "text": f"{len(mismatched)} link(s) show one address but go to another "
                    f"(e.g. text '{shown}' goes to {real})",
        })
    if at_tricks:
        findings.append({
            "code": "link_at_trick",
            "text": f"{len(at_tricks)} link(s) use the '@' trick to hide the real "
                    f"destination (e.g. goes to {at_tricks[0][1]})",
        })
    if ip_links:
        findings.append({"code": "link_raw_ip",
                         "text": f"{len(ip_links)} link(s) use a raw IP address (e.g. {ip_links[0]})"})
    if shortened:
        findings.append({"code": "link_shortener",
                         "text": f"{len(shortened)} link(s) use a URL shortener (e.g. {shortened[0]})"})
    for host, (brand, reason) in lookalikes:
        findings.append({"code": "link_lookalike", "brand": brand,
                         "text": f"Link domain {host} resembles {brand}: it {reason}"})

    return {"link_count": len(links), "findings": findings}


def _find_phrases(text):
    text = " ".join(TAG_RE.sub(" ", text).lower().split())
    return [p for p in URGENT_PHRASES if re.search(rf"\b{re.escape(p)}\b", text)]


def check_wording(subject, body):
    """Look for pressure or urgency wording in the subject and body."""
    subject_hits = _find_phrases(subject or "")
    body_hits = _find_phrases(body or "")

    findings = []
    if subject_hits:
        findings.append({"code": "urgent_subject",
                         "text": f"Subject uses urgent wording: {', '.join(subject_hits)}"})
    if body_hits:
        findings.append({"code": "pressure_body",
                         "text": f"Body uses pressure wording: {', '.join(body_hits[:5])}"})

    return {"subject_phrases": subject_hits, "body_phrases": body_hits, "findings": findings}


def check_attachments(attachments):
    """Flag attachments whose file type runs code. Only the name is read.

    `attachments` comes from parser.extract_attachments.
    """
    findings = []
    for att in attachments:
        parts = att["filename"].lower().strip().split(".")
        if len(parts) < 2 or parts[-1] not in RISKY_EXTENSIONS:
            continue
        text = f"Attachment {att['filename']} is a .{parts[-1]} file, which runs code when opened"
        if len(parts) >= 3 and parts[-2] in DECOY_EXTENSIONS:
            text += f", disguised as a .{parts[-2]}"
        findings.append({"code": "risky_attachment", "text": text})

    return {"findings": findings}


def adjust_for_verified_brand(findings, auth):
    """Lower lookalike-link points when the brand itself verifiably sent the email.

    If DMARC passed for adib.ae, ADIB's own servers sent the email, so a link to
    a similar-looking domain is most likely ADIB's own extra domain, not a trap.
    It keeps a few points and stays visible, because a hacked account is possible.
    """
    if auth.get("dmarc") != "pass" or not auth.get("dmarc_from"):
        return findings
    verified_org = registrable_domain(auth["dmarc_from"])

    adjusted = []
    for finding in findings:
        if finding["code"] == "link_lookalike" and finding.get("brand") == verified_org:
            finding = {
                "code": "link_lookalike_verified_sender",
                "brand": finding["brand"],
                "text": finding["text"] + f" (but the email passed DMARC for {verified_org}, "
                                          "so it is probably the brand's own domain)",
            }
        adjusted.append(finding)
    return adjusted