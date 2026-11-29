"""Tests for reading Gmail and Microsoft 365 authentication results."""

import unittest
from email.message import EmailMessage

from analyzer.auth_checks import auth_findings, parse_auth_results
from analyzer.parser import get_trusted_auth_results

MICROSOFT_AR = ("spf=pass (sender IP is 52.102.149.8) smtp.mailfrom=cnulibxk.onmicrosoft.com; "
                "dkim=none (message not signed) header.d=none;dmarc=none action=none "
                "header.from=icloudstorage4k.example;compauth=fail reason=001")
MICROSOFT_RECEIVED = ("from SA2PR10MB4668.namprd10.prod.outlook.com (::1) by "
                      "MW4PR10MB5749.namprd10.prod.outlook.com with HTTPS; Thu, 2 Apr 2026 06:15:26 +0000")


def message(received, *auth_headers):
    msg = EmailMessage()
    msg["Received"] = received
    for header in auth_headers:
        msg["Authentication-Results"] = header
    return msg


class TrustedHeaderTests(unittest.TestCase):

    def test_microsoft_header_trusted_when_microsoft_received_it(self):
        msg = message(MICROSOFT_RECEIVED, MICROSOFT_AR)
        self.assertEqual(get_trusted_auth_results(msg), MICROSOFT_AR)

    def test_microsoft_style_header_ignored_if_microsoft_did_not_receive_it(self):
        msg = message("from mail.attacker.example by mx.attacker.example", MICROSOFT_AR)
        self.assertIsNone(get_trusted_auth_results(msg))

    def test_only_the_top_microsoft_header_is_used(self):
        fake = "spf=pass; dkim=pass; dmarc=pass header.from=attacker.example"
        msg = message(MICROSOFT_RECEIVED, MICROSOFT_AR, fake)
        self.assertEqual(get_trusted_auth_results(msg), MICROSOFT_AR)


class MicrosoftParsingTests(unittest.TestCase):

    def test_reads_microsoft_results(self):
        auth = parse_auth_results(MICROSOFT_AR)
        self.assertEqual(auth["spf"], "pass")
        self.assertEqual(auth["dkim"], "none")
        self.assertEqual(auth["dmarc"], "none")
        self.assertEqual(auth["compauth"], "fail")
        self.assertEqual(auth["dmarc_from"], "icloudstorage4k.example")

    def test_compauth_fail_is_a_finding(self):
        codes = {f["code"] for f in auth_findings(parse_auth_results(MICROSOFT_AR))}
        self.assertIn("compauth_fail", codes)
        self.assertIn("no_dmarc", codes)

    def test_bestguesspass_means_no_dmarc_record(self):
        header = "spf=pass smtp.mailfrom=x.example; dkim=pass header.d=x.example;dmarc=bestguesspass action=none header.from=x.example;compauth=pass reason=109"
        codes = {f["code"] for f in auth_findings(parse_auth_results(header))}
        self.assertEqual(codes, {"no_dmarc"})

    def test_gmail_header_still_works(self):
        header = "mx.google.com; dkim=pass header.i=@x.example; spf=pass smtp.mailfrom=x.example; dmarc=pass (p=REJECT) header.from=x.example"
        auth = parse_auth_results(header)
        self.assertEqual((auth["spf"], auth["dkim"], auth["dmarc"]), ("pass", "pass", "pass"))
        self.assertEqual(auth_findings(auth), [])


if __name__ == "__main__":
    unittest.main()