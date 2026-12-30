import unittest

from rules import (
    check_content_security_policy,
    check_hsts,
    check_referrer_policy,
    check_x_content_type_options,
    check_x_frame_options,
    check_permissions_policy
)


class TestCheckHsts(unittest.TestCase):
    def test_missing_header(self):
        finding = check_hsts({})

        self.assertEqual(finding.status, "missing")
        self.assertEqual(finding.severity, "high")
        self.assertIsNone(finding.value)

    def test_weak_short_max_age(self):
        headers = {
            "strict-transport-security": "max-age=300",
        }

        finding = check_hsts(headers)

        self.assertEqual(finding.status, "weak")

    def test_weak_invalid_max_age(self):
        headers = {
            "strict-transport-security": "max-age=abc",
        }

        finding = check_hsts(headers)

        self.assertEqual(finding.status, "weak")

    def test_ok_strong_hsts(self):
        headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
        }

        finding = check_hsts(headers)

        self.assertEqual(finding.status, "ok")
        self.assertEqual(finding.recommendation, "")

    def test_ok_without_include_subdomains(self):
        headers = {
            "strict-transport-security": "max-age=31536000",
        }

        finding = check_hsts(headers)

        self.assertEqual(finding.status, "ok")
        self.assertIn("includeSubDomains", finding.recommendation)

class TestCheckXFrameOptions(unittest.TestCase):
    def test_missing_header(self):
        finding = check_x_frame_options({})

        self.assertEqual(finding.status, "missing")
        self.assertEqual(finding.severity, "medium")

    def test_ok_deny(self):
        headers = {
            "x-frame-options": "deny",
        }

        finding = check_x_frame_options(headers)

        self.assertEqual(finding.status, "ok")

    def test_ok_sameorigin(self):
        headers = {
            "X-Frame-Options": "SAMEORIGIN",
        }

        finding = check_x_frame_options(headers)

        self.assertEqual(finding.status, "ok")

    def test_weak_allow_from(self):
        headers = {
            "x-frame-options": "ALLOW-FROM https://example.com",
        }

        finding = check_x_frame_options(headers)

        self.assertEqual(finding.status, "weak")

    def test_ok_csp_frame_ancestors_none(self):
        headers = {
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        }

        finding = check_x_frame_options(headers)

        self.assertEqual(finding.status, "ok")

    def test_missing_when_frame_ancestors_wildcard(self):
        headers = {
            "content-security-policy": "default-src 'self'; frame-ancestors *",
        }

        finding = check_x_frame_options(headers)

        self.assertEqual(finding.status, "missing")

class TestCheckXContentTypeOptions(unittest.TestCase):
    def test_missing_header(self):
        finding = check_x_content_type_options({})

        self.assertEqual(finding.status, "missing")
        self.assertEqual(finding.severity, "medium")

    def test_ok_nosniff(self):
        headers = {
            "x-content-type-options": "nosniff",
        }

        finding = check_x_content_type_options(headers)

        self.assertEqual(finding.status, "ok")

    def test_weak_wrong_value(self):
        headers = {
            "x-content-type-options": "off",
        }

        finding = check_x_content_type_options(headers)

        self.assertEqual(finding.status, "weak")

class TestCheckContentSecurityPolicy(unittest.TestCase):
    def test_missing_header(self):
        finding = check_content_security_policy({})

        self.assertEqual(finding.status, "missing")
        self.assertEqual(finding.severity, "high")

    def test_ok_strict_csp(self):
        headers = {
            "content-security-policy": "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'self'",
        }

        finding = check_content_security_policy(headers)

        self.assertEqual(finding.status, "ok")

    def test_ok_unsafe_inline_only_for_styles(self):
        headers = {
            "content-security-policy": "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'",
        }

        finding = check_content_security_policy(headers)

        self.assertEqual(finding.status, "ok")

    def test_weak_unsafe_inline_scripts(self):
        headers = {
            "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'",
        }

        finding = check_content_security_policy(headers)

        self.assertEqual(finding.status, "weak")

    def test_weak_wildcard_default(self):
        headers = {
            "content-security-policy": "default-src *",
        }

        finding = check_content_security_policy(headers)

        self.assertEqual(finding.status, "weak")

    def test_weak_no_script_restriction(self):
        headers = {
            "content-security-policy": "img-src 'self'",
        }

        finding = check_content_security_policy(headers)

        self.assertEqual(finding.status, "weak")

class TestCheckReferrerPolicy(unittest.TestCase):
    def test_missing_header(self):
        finding = check_referrer_policy({})

        self.assertEqual(finding.status, "missing")
        self.assertEqual(finding.severity, "low")

    def test_ok_strict_origin_when_cross_origin(self):
        headers = {
            "referrer-policy": "strict-origin-when-cross-origin",
        }

        finding = check_referrer_policy(headers)

        self.assertEqual(finding.status, "ok")

    def test_ok_github_fallback_list(self):
        headers = {
            "referrer-policy": "origin-when-cross-origin, strict-origin-when-cross-origin",
        }

        finding = check_referrer_policy(headers)

        self.assertEqual(finding.status, "ok")

    def test_weak_unsafe_url(self):
        headers = {
            "referrer-policy": "unsafe-url",
        }

        finding = check_referrer_policy(headers)

        self.assertEqual(finding.status, "weak")

    def test_weak_origin_when_cross_origin(self):
        headers = {
            "referrer-policy": "origin-when-cross-origin",
        }

        finding = check_referrer_policy(headers)

        self.assertEqual(finding.status, "weak")

class TestCheckPermissionsPolicy(unittest.TestCase):
    def test_missing_header(self):
        finding = check_permissions_policy({})

        self.assertEqual(finding.status, "missing")
        self.assertEqual(finding.severity, "low")

    def test_ok_all_restricted(self):
        headers = {
            "permissions-policy": "camera=(), microphone=(), geolocation=()",
        }

        finding = check_permissions_policy(headers)

        self.assertEqual(finding.status, "ok")

    def test_ok_self_only(self):
        headers = {
            "permissions-policy": "camera=(self), microphone=(self), geolocation=(self)",
        }

        finding = check_permissions_policy(headers)

        self.assertEqual(finding.status, "ok")

    def test_weak_wildcard_camera(self):
        headers = {
            "permissions-policy": "camera=*, microphone=(), geolocation=()",
        }

        finding = check_permissions_policy(headers)

        self.assertEqual(finding.status, "weak")

    def test_weak_incomplete(self):
        headers = {
            "permissions-policy": "geolocation=()",
        }

        finding = check_permissions_policy(headers)

        self.assertEqual(finding.status, "weak")

if __name__ == "__main__":
    unittest.main()