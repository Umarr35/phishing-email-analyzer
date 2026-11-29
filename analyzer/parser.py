"""Parse a .eml file into structured data. Never opens attachments."""

import hashlib
import re
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path

# Only trust Authentication-Results added by the analyst's own mail provider.
TRUSTED_AUTHSERV_ID = "mx.google.com"

# Microsoft 365 / Outlook writes its header without a server name, so we
# recognise it by Microsoft's own server in the top Received header instead.
MICROSOFT_RECEIVER_RE = re.compile(r"\bby\s+\S+\.(?:prod|protection)\.outlook\.com\b", re.IGNORECASE)

# Finds http/https URLs in plain text.
URL_PATTERN = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)


def load_email(path):
    """Read the raw bytes of an .eml file into an email message object."""
    with open(path, "rb") as f:
        return BytesParser(policy=policy.default).parse(f)


def get_trusted_auth_results(msg):
    """Return the Authentication-Results header written by Gmail or Microsoft 365.

    Each mail server adds its headers ON TOP of the ones already there, so the
    receiving provider's header is the top one. A sender can insert a fake one,
    but it always ends up lower down, so we never use later matches.
    """
    headers = [str(h) for h in msg.get_all("Authentication-Results", [])]

    # Gmail: the header starts with Gmail's server name.
    for header in headers:
        if header.strip().lower().startswith(TRUSTED_AUTHSERV_ID):
            return header

    # Microsoft 365: only if Microsoft received the email (top Received header),
    # and only the top Authentication-Results header.
    received = msg.get_all("Received", [])
    if headers and received and MICROSOFT_RECEIVER_RE.search(" ".join(str(received[0]).split())):
        return headers[0]
    return None


def _part_text(part):
    """Decode one body part to text without crashing on bad encodings."""
    try:
        return part.get_content()
    except (LookupError, UnicodeDecodeError):
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", errors="replace")


def get_body(msg):
    """Return (body_type, text), preferring plain text over HTML."""
    part = msg.get_body(preferencelist=("plain", "html"))
    if part is None:
        return None, ""
    return part.get_content_subtype(), _part_text(part)


class _LinkCollector(HTMLParser):
    """Collect each <a href="..."> link together with its visible text."""

    def __init__(self):
        super().__init__()
        self.links = []
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self._href = href.strip()
                self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            text = " ".join("".join(self._text).split())
            self.links.append({"url": self._href, "text": text})
            self._href = None


def extract_links(msg):
    """Return a list of {url, text, source} for every http(s) link.

    HTML links keep their visible text, so Day 6 can compare what the
    reader sees with where the link really goes. Links are never visited.
    """
    links = []
    seen_urls = set()

    html_part = msg.get_body(preferencelist=("html",))
    if html_part is not None:
        collector = _LinkCollector()
        collector.feed(_part_text(html_part))
        for link in collector.links:
            url = link["url"]
            if url.lower().startswith(("http://", "https://")) and url not in seen_urls:
                seen_urls.add(url)
                links.append({"url": url, "text": link["text"], "source": "html"})

    plain_part = msg.get_body(preferencelist=("plain",))
    if plain_part is not None:
        for url in URL_PATTERN.findall(_part_text(plain_part)):
            url = url.rstrip(".,;:!?")
            if url not in seen_urls:
                seen_urls.add(url)
                links.append({"url": url, "text": "", "source": "plain"})

    return links


def extract_attachments(msg):
    """Return name, type, size and SHA-256 for each attachment.

    The bytes are only read into memory and hashed. Nothing is saved to
    disk, opened or run.
    """
    attachments = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = part.get_content_disposition()
        filename = part.get_filename()
        if disposition != "attachment" and not filename:
            continue
        payload = part.get_payload(decode=True) or b""
        attachments.append({
            "filename": filename or "(no name)",
            "content_type": part.get_content_type(),
            "disposition": disposition or "none",
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        })
    return attachments


def parse_email(path):
    """Parse one .eml file and return its key fields as a dictionary."""
    msg = load_email(path)
    body_type, body = get_body(msg)
    return {
        "file": Path(path).name,
        "from": str(msg.get("From", "")),
        "to": str(msg.get("To", "")),
        "reply_to": str(msg.get("Reply-To", "")) or None,
        "return_path": str(msg.get("Return-Path", "")) or None,
        "subject": str(msg.get("Subject", "")),
        "date": str(msg.get("Date", "")),
        "auth_results": get_trusted_auth_results(msg),
        "body_type": body_type,
        "body": body,
        "links": extract_links(msg),
        "attachments": extract_attachments(msg),
    }