"""Tests for the checks, and the whole analysis on fake emails. No real API is called."""

import unittest
from unittest.mock import patch

import analyze
from analyzer.content_checks import check_attachments
from analyzer.report import format_html
from analyzer.sender_checks import check_lookalike

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

FAKE_PAYPAL = {
    "file": "fake_paypal.eml",
    "from": "PayPal Support <alert@paypa1-support.com>",
    "to": "you@example.com",
    "reply_to": "help@secure-mailbox.example",
    "return_path": "<bounce@paypa1-support.com>",
    "subject": "URGENT: your account has been suspended",
    "date": "",
    "body": "Unusual activity was found. Verify your account within 24 hours.",
    "links": [{"url": "http://paypa1-support.com/verify", "text": "www.paypal.com"}],
    "attachments": [{"filename": "invoice.pdf.exe", "sha256": "0" * 64}],
    "auth_results": ("mx.google.com; spf=fail smtp.mailfrom=paypa1-support.com; "
                     "dkim=none; dmarc=fail (p=REJECT) header.from=paypa1-support.com"),
}

FAKE_EICAR = {
    "file": "fake_eicar.eml",
    "from": "test@example.com", "to": "", "reply_to": None, "return_path": None,
    "subject": "Your document", "date": "", "body": "See attached.",
    "links": [],
    "attachments": [{"filename": "eicar_test.txt", "sha256": EICAR_SHA256}],
    "auth_results": None,
}


class LookalikeTests(unittest.TestCase):

    def test_flags_swapped_letters(self):
        self.assertIsNotNone(check_lookalike("paypa1.com"))

    def test_real_brand_and_its_subdomains_are_fine(self):
        self.assertIsNone(check_lookalike("paypal.com"))
        self.assertIsNone(check_lookalike("email.paypal.com"))

    def test_unrelated_domain_is_fine(self):
        self.assertIsNone(check_lookalike("glassdoor.com"))


class AttachmentTests(unittest.TestCase):

    def test_flags_disguised_exe(self):
        findings = check_attachments([{"filename": "invoice.pdf.exe"}])["findings"]
        self.assertEqual(findings[0]["code"], "risky_attachment")
        self.assertIn("disguised as a .pdf", findings[0]["text"])

    def test_normal_pdf_is_fine(self):
        self.assertEqual(check_attachments([{"filename": "Report.PDF"}])["findings"], [])


class WholeAnalysisTests(unittest.TestCase):

    def test_fake_paypal_phishing_is_high(self):
        result = analyse_offline(FAKE_PAYPAL)
        self.assertEqual(result["verdict"], "HIGH")
        codes = {item["code"] for item in result["evidence"]}
        self.assertTrue({"dmarc_fail", "sender_lookalike", "reply_to_mismatch",
                         "link_text_mismatch", "risky_attachment"} <= codes)

    def test_malicious_attachment_from_virustotal_is_scored(self):
        # Pretend VirusTotal answered, so the test needs no internet and no API key.
        fake_reply = {
            "urls": [], "ip": None, "notes": [],
            "files": [{"filename": "eicar_test.txt", "status": "found",
                       "malicious": 62, "suspicious": 0}],
            "findings": [{"code": "vt_attachment_malicious",
                          "text": "Attachment eicar_test.txt flagged by 62 VirusTotal vendor(s)"}],
        }
        with patch("analyze.check_reputation", return_value=fake_reply):
            result = analyze.analyse_parsed(FAKE_EICAR, use_reputation=True)
        codes = {item["code"] for item in result["evidence"]}
        self.assertIn("vt_attachment_malicious", codes)

    def test_html_report_escapes_attacker_text(self):
        evil = dict(FAKE_PAYPAL, subject="<script>alert('x')</script>")
        page = format_html([analyse_offline(evil)])
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<a ", page)  # links are never clickable


def analyse_offline(parsed):
    return analyze.analyse_parsed(parsed, use_reputation=False)


if __name__ == "__main__":
    unittest.main()