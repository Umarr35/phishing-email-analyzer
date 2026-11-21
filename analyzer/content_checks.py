"""Check links and wording for common phishing signs. Links are never visited."""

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
        findings.append(
            f"{len(mismatched)} link(s) show one address but go to another "
            f"(e.g. text '{shown}' goes to {real})"
        )
    if at_tricks:
        findings.append(
            f"{len(at_tricks)} link(s) use the '@' trick to hide the real "
            f"destination (e.g. goes to {at_tricks[0][1]})"
        )
    if ip_links:
        findings.append(f"{len(ip_links)} link(s) use a raw IP address (e.g. {ip_links[0]})")
    if shortened:
        findings.append(f"{len(shortened)} link(s) use a URL shortener (e.g. {shortened[0]})")
    for host, (brand, reason) in lookalikes:
        findings.append(f"Link domain {host} resembles {brand}: it {reason}")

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
        findings.append(f"Subject uses urgent wording: {', '.join(subject_hits)}")
    if body_hits:
        findings.append(f"Body uses pressure wording: {', '.join(body_hits[:5])}")

    return {"subject_phrases": subject_hits, "body_phrases": body_hits, "findings": findings}