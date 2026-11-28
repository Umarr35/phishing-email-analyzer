"""Tests for analyzer/parser.py. Run all tests with: python -m unittest discover tests"""

import hashlib
import tempfile
import unittest
from pathlib import Path

from analyzer.parser import parse_email
from helpers import make_email


class ParserTests(unittest.TestCase):

    def setUp(self):
        # A fresh temporary folder for each test, deleted afterwards.
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name) / "test.eml"

    def tearDown(self):
        self.folder.cleanup()

    def test_reads_basic_headers(self):
        make_email(self.path, subject="Hello there")
        parsed = parse_email(self.path)
        self.assertEqual(parsed["from"], "Example News <news@example.org>")
        self.assertEqual(parsed["subject"], "Hello there")
        self.assertEqual(parsed["file"], "test.eml")

    def test_finds_html_links_with_their_visible_text(self):
        make_email(self.path)
        links = parse_email(self.path)["links"]
        self.assertIn({"url": "https://shop.example.net/sale", "text": "www.example.net",
                       "source": "html"}, links)

    def test_plain_text_link_loses_trailing_full_stop(self):
        make_email(self.path)
        urls = [link["url"] for link in parse_email(self.path)["links"]]
        self.assertIn("https://example.org/story", urls)

    def test_attachment_is_hashed_correctly(self):
        data = b"pretend invoice contents"
        make_email(self.path, attachment=("invoice.pdf", data))
        attachments = parse_email(self.path)["attachments"]
        self.assertEqual(len(attachments), 1)
        self.assertEqual(attachments[0]["filename"], "invoice.pdf")
        self.assertEqual(attachments[0]["sha256"], hashlib.sha256(data).hexdigest())

    def test_ignores_fake_auth_header_added_lower_down(self):
        fake = "mx.google.com; spf=pass; dkim=pass; dmarc=pass header.from=attacker.example"
        make_email(self.path, extra_auth=fake)
        auth = parse_email(self.path)["auth_results"]
        self.assertIn("header.from=example.org", auth)
        self.assertNotIn("attacker.example", auth)


if __name__ == "__main__":
    unittest.main()