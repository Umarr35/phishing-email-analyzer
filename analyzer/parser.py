"""Parse a .eml file into structured data. Never opens attachments."""

from email import policy
from email.parser import BytesParser
from pathlib import Path

# Only trust Authentication-Results added by our own mail provider.
TRUSTED_AUTHSERV_ID = "mx.google.com"


def load_email(path):
    """Read the raw bytes of an .eml file into an email message object."""
    with open(path, "rb") as f:
        return BytesParser(policy=policy.default).parse(f)


def get_trusted_auth_results(msg):
    """Return the first Authentication-Results header written by Gmail.

    Gmail adds its header at the top, so the first match is Gmail's.
    A sender can insert a fake one lower down, so we never use later matches.
    """
    for header in msg.get_all("Authentication-Results", []):
        if str(header).strip().lower().startswith(TRUSTED_AUTHSERV_ID):
            return str(header)
    return None


def get_body(msg):
    """Return (body_type, text), preferring plain text over HTML."""
    part = msg.get_body(preferencelist=("plain", "html"))
    if part is None:
        return None, ""
    try:
        text = part.get_content()
    except (LookupError, UnicodeDecodeError):
        payload = part.get_payload(decode=True) or b""
        text = payload.decode("utf-8", errors="replace")
    return part.get_content_subtype(), text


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
    }