import unittest

from rules import Finding
from scoring import calculate_score, grade_for_score


def make_finding(status, severity):
    return Finding(
        header="Test-Header",
        status=status,
        severity=severity,
        value=None,
        message="Test message.",
        recommendation="",
    )


class TestCalculateScore(unittest.TestCase):
    def test_all_ok_scores_100(self):
        findings = [
            make_finding("ok", "high"),
            make_finding("ok", "high"),
            make_finding("ok", "medium"),
            make_finding("ok", "medium"),
            make_finding("ok", "low"),
            make_finding("ok", "low"),
        ]

        self.assertEqual(calculate_score(findings), 100)

    def test_github_like_scores_95(self):
        findings = [
            make_finding("ok", "high"),
            make_finding("ok", "high"),
            make_finding("ok", "medium"),
            make_finding("ok", "medium"),
            make_finding("ok", "low"),
            make_finding("missing", "low"),
        ]

        self.assertEqual(calculate_score(findings), 95)

    def test_all_missing_scores_0(self):
        findings = [
            make_finding("missing", "high"),
            make_finding("missing", "high"),
            make_finding("missing", "medium"),
            make_finding("missing", "medium"),
            make_finding("missing", "low"),
            make_finding("missing", "low"),
        ]

        self.assertEqual(calculate_score(findings), 0)

    def test_weak_high_scores_half(self):
        findings = [
            make_finding("weak", "high"),
        ]

        self.assertEqual(calculate_score(findings), 15)


class TestGradeForScore(unittest.TestCase):
    def test_grade_boundaries(self):
        self.assertEqual(grade_for_score(100), "A")
        self.assertEqual(grade_for_score(90), "A")
        self.assertEqual(grade_for_score(89), "B")
        self.assertEqual(grade_for_score(80), "B")
        self.assertEqual(grade_for_score(79), "C")
        self.assertEqual(grade_for_score(70), "C")
        self.assertEqual(grade_for_score(69), "D")
        self.assertEqual(grade_for_score(60), "D")
        self.assertEqual(grade_for_score(59), "F")
        self.assertEqual(grade_for_score(0), "F")


if __name__ == "__main__":
    unittest.main()