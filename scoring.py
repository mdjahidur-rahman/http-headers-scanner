SEVERITY_POINTS = {
    "high": 30,
    "medium": 15,
    "low": 5,
}

def score_finding(finding):
    full_points = SEVERITY_POINTS[finding.severity]

    if finding.status == "ok":
        return full_points

    if finding.status == "weak":
        return full_points // 2

    return 0

def calculate_score(findings):
    total_score = 0

    for finding in findings:
        total_score = total_score + score_finding(finding)

    return total_score


def grade_for_score(score):
    if score >= 90:
        return "A"

    if score >= 80:
        return "B"

    if score >= 70:
        return "C"

    if score >= 60:
        return "D"

    return "F"