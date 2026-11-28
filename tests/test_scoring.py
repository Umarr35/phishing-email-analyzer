"""Tests for analyzer/scoring.py."""

import unittest

from analyzer.scoring import POINTS, score_email, verdict_for


def finding(code, text="test finding"):
    return {"code": code, "text": text}


class ScoringTests(unittest.TestCase):

    def test_no_findings_is_low_zero(self):
        result = score_email([])
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["verdict"], "LOW")

    def test_points_come_from_the_table(self):
        result = score_email([finding("dmarc_fail"), finding("urgent_subject")])
        self.assertEqual(result["score"], POINTS["dmarc_fail"] + POINTS["urgent_subject"])

    def test_every_point_has_a_reason(self):
        result = score_email([finding("dmarc_fail", "DMARC failed for x.example")])
        self.assertEqual(result["evidence"][0]["text"], "DMARC failed for x.example")

    def test_same_code_is_only_counted_once(self):
        result = score_email([finding("vt_link_malicious")] * 3)
        self.assertEqual(result["score"], POINTS["vt_link_malicious"])
        self.assertEqual(len(result["evidence"]), 3)  # all three are still shown

    def test_score_never_goes_above_100(self):
        result = score_email([finding(code) for code in POINTS])
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["verdict"], "HIGH")

    def test_unknown_code_gives_a_warning_not_silence(self):
        result = score_email([finding("typo_code")])
        self.assertEqual(result["score"], 0)
        self.assertTrue(any("typo_code" in note for note in result["notes"]))

    def test_verdict_boundaries(self):
        self.assertEqual(verdict_for(24), "LOW")
        self.assertEqual(verdict_for(25), "MEDIUM")
        self.assertEqual(verdict_for(59), "MEDIUM")
        self.assertEqual(verdict_for(60), "HIGH")

    def test_skipped_notes_add_no_points(self):
        result = score_email([], ["Skipped: could not reach VirusTotal"])
        self.assertEqual(result["score"], 0)
        self.assertIn("Skipped: could not reach VirusTotal", result["notes"])


if __name__ == "__main__":
    unittest.main()
