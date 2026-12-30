import argparse
import json
import sys
from dataclasses import asdict

from fetcher import FetchError, fetch_headers
from scoring import SEVERITY_POINTS, calculate_score, grade_for_score, score_finding

from rules import (
    check_content_security_policy,
    check_hsts,
    check_referrer_policy,
    check_x_content_type_options,
    check_x_frame_options,
    check_permissions_policy
)

STATUS_COLORS = {
    "ok": "\033[92m",
    "weak": "\033[93m",
    "missing": "\033[91m",
}

RESET_COLOR = "\033[0m"


def color_status(status, use_color):
    status_text = status.upper()

    if not use_color:
        return status_text

    color_code = STATUS_COLORS[status]
    return f"{color_code}{status_text}{RESET_COLOR}"

def print_finding(finding, use_color):
    status_text = color_status(finding.status, use_color)
    print(f"[{status_text}] {finding.header} ({finding.severity})")

    if finding.value is None:
        print("  Value: (missing)")
    elif len(finding.value) > 120:
        print(f"  Value: {finding.value[:117]}...")
    else:
        print(f"  Value: {finding.value}")

    print(f"  {finding.message}")

    if finding.recommendation:
        print(f"  Recommendation: {finding.recommendation}")

    print()

def print_summary_table(findings, use_color):
    print(f"{'Header':<28} {'Status':<10} {'Severity':<10} Points")
    print(f"{'-' * 28} {'-' * 10} {'-' * 10} ------")

    for finding in findings:
        earned_points = score_finding(finding)
        full_points = SEVERITY_POINTS[finding.severity]
        status_text = color_status(finding.status, use_color)

        # Colour codes take invisible space, so pad the status manually.
        visible_status_length = len(finding.status.upper())
        status_padding = " " * (10 - visible_status_length)

        print(
            f"{finding.header:<28} "
            f"{status_text}{status_padding} "
            f"{finding.severity:<10} "
            f"{earned_points}/{full_points}"
        )

    print()

def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Check the security response headers of a website and give it a score out of 100."
    )

    parser.add_argument(
        "url",
        help="URL to scan, for example https://github.com",
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Seconds to wait for the site to respond. Default: 10",
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the result as JSON instead of text.",
    )

    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Do not use coloured output.",
    )

    return parser.parse_args()

def main():
    arguments = parse_arguments()
    url = arguments.url

    try:
        status_code, headers, final_url = fetch_headers(url, timeout=arguments.timeout)
    except FetchError as error:
        print(f"Error: {error}")
        return 1

    findings = [
        check_content_security_policy(headers),
        check_hsts(headers),
        check_x_frame_options(headers),
        check_x_content_type_options(headers),
        check_referrer_policy(headers),
        check_permissions_policy(headers),
    ]
    
    score = calculate_score(findings)
    grade = grade_for_score(score)

    if arguments.json:
        result = {
            "url": url,
            "final_url": final_url,
            "status_code": status_code,
            "score": score,
            "grade": grade,
            "findings": [asdict(finding) for finding in findings],
        }

        print(json.dumps(result, indent=2))
        return 0

    use_color = not arguments.no_color and sys.stdout.isatty()

    print(f"URL: {url}")

    if final_url != url:
        print(f"Final URL: {final_url}")

    print(f"Status: {status_code}")
    print()

    print_summary_table(findings, use_color)

    for finding in findings:
        print_finding(finding, use_color)

    print(f"Score: {score}/100")
    print(f"Grade: {grade}")

    return 0


if __name__ == "__main__":
    sys.exit(main())