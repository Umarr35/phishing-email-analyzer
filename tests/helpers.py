"""Builds fake .eml files for the tests, so no real (personal) email is needed."""

from email.message import EmailMessage

GOOGLE_AUTH = (
    "mx.google.com; dkim=pass header.i=@example.org; "
    "spf=pass (google.com: domain of news@example.org designates 8.8.8.8 as permitted sender) "
    "smtp.mailfrom=news@example.org; dmarc=pass (p=NONE) header.from=example.org"
)


def make_email(path, subject="Weekly digest", attachment=None, extra_auth=None):
    """Write a small, safe test email to `path` and return the attachment bytes used."""
    msg = EmailMessage()
    msg["Authentication-Results"] = GOOGLE_AUTH
    if extra_auth:
        # A second header lower down, like one an attacker could add themselves.
        msg["Authentication-Results"] = extra_auth
    msg["From"] = "Example News <news@example.org>"
    msg["To"] = "reader@example.com"
    msg["Subject"] = subject
    msg.set_content("Read the full story at https://example.org/story.")
    msg.add_alternative(
        '<p>Visit <a href="https://example.org/home">our website</a> '
        'or <a href="https://shop.example.net/sale">www.example.net</a></p>',
        subtype="html",
    )
    if attachment:
        name, data = attachment
        msg.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    path.write_bytes(bytes(msg))