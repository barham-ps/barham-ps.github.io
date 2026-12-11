import unittest
from scripts import security_headers_audit as audit


class SecurityHeaderTests(unittest.TestCase):
    def setUp(self):
        self.headers = {
            "content-security-policy": "default-src 'none'; script-src 'self'; script-src-attr 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'",
            "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
            "x-frame-options": "DENY", "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
            "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
            "cross-origin-opener-policy": "same-origin", "cross-origin-resource-policy": "same-origin",
            "cache-control": "no-store", "x-robots-tag": "noindex, nofollow, noarchive",
            "x-family-guard": "omega-pages"
        }

    def test_strict_values_not_presence(self):
        self.assertTrue(all(audit.header_checks(self.headers, "relief").values()))
        for key, value, label in [
            ("strict-transport-security", "max-age=0", "HSTS >= 1 year"),
            ("strict-transport-security", "max-age=31536000; max-age=0", "HSTS >= 1 year"),
            ("strict-transport-security", "max-age=31536000, max-age=0", "HSTS >= 1 year"),
            ("content-security-policy", "default-src *; frame-ancestors *", "CSP"),
            ("permissions-policy", "camera=*", "Permissions-Policy"),
            ("x-content-type-options", "wrong", "X-Content-Type-Options"),
            ("cache-control", "public, max-age=60", "No-store"),
            ("access-control-allow-origin", "*", "No cross-origin browser read"),
        ]:
            with self.subTest(key=key, value=value):
                self.assertFalse(audit.header_checks({**self.headers, key: value}, "relief")[label])

    def test_csp_regression_in_effective_directives(self):
        good = self.headers["content-security-policy"]
        for bad in (good.replace("default-src 'none'", "default-src 'self'"),
                    good.replace("base-uri 'none'", "base-uri 'self'"),
                    good.replace("script-src-attr 'none'", "script-src-attr 'unsafe-inline'"),
                    good + "; script-src-elem https:",
                    good + "; script-src 'unsafe-inline'"):
            with self.subTest(policy=bad):
                self.assertFalse(audit.header_checks({**self.headers, "content-security-policy": bad}, "public")["CSP"])

    def test_final_response_is_used_and_duplicates_visible(self):
        status, headers = audit.parse_headers("HTTP/1.1 200 Connection established\r\nX-Untrusted: yes\r\n\r\nHTTP/2 404\r\nX-Foo: one\r\nx-foo: two\r\n")
        self.assertEqual(status, 404)
        self.assertEqual(headers, {"x-foo": "one, two"})

    def test_github_gaps_not_passes_and_pages_fails(self):
        headers = {"strict-transport-security": "max-age=31556952"}
        fake = lambda *_: (200, headers)
        route = ("/", "public", 200)
        github = audit.inspect(audit.GITHUB, route, fake)["checks"]
        pages = audit.inspect(audit.PAGES, route, fake)["checks"]
        self.assertEqual(github["HSTS >= 1 year"], "PASS")
        self.assertEqual(github["X-Content-Type-Options"], "HOSTING_LIMIT")
        self.assertEqual(pages["X-Content-Type-Options"], "FAIL")
        self.assertEqual(pages["Edge guard"], "FAIL")

    def test_redirect_does_not_follow_or_accept_external_host(self):
        fake = lambda *args: (301, {"location": "https://external.invalid/"})
        self.assertEqual(audit.inspect_redirect(audit.PAGES, fake)["checks"]["HTTPS redirect"], "FAIL")
        fake = lambda *args: (308, {"location": "https://" + audit.PAGES + "/"})
        self.assertEqual(audit.inspect_redirect(audit.PAGES, fake)["checks"]["HTTPS redirect"], "PASS")

    def test_denial_requires_isolation_and_noindex(self):
        result = audit.inspect(audit.PAGES, ("/unknown", "guard", 404),
                               lambda *_: (404, {**self.headers, "x-family-guard": "omega-denied"}))
        self.assertNotIn("FAIL", result["checks"].values())

    def test_static_strict_csp_and_document_cors(self):
        policy = self.headers["content-security-policy"].replace("script-src 'self'", "script-src 'none'")
        policy += "; style-src 'self'; form-action 'none'; trusted-types 'none'; require-trusted-types-for 'script'"
        good = {**self.headers, "content-security-policy": policy, "cross-origin-embedder-policy": "credentialless"}
        route = ("/about/", "public", 200)
        self.assertNotIn("FAIL", audit.inspect(audit.PAGES, route, lambda *_: (200, good))["checks"].values())
        bad = {**good, "content-security-policy": policy.replace("style-src 'self'", "style-src 'self' 'unsafe-inline'"),
               "access-control-allow-origin": "*"}
        checks = audit.inspect(audit.PAGES, route, lambda *_: (200, bad))["checks"]
        self.assertEqual(checks["Strict static CSP"], "FAIL")
        self.assertEqual(checks["No cross-origin document read"], "FAIL")
        bad = {**good, "content-security-policy": self.headers["content-security-policy"],
               "content-security-policy-report-only": policy}
        self.assertEqual(audit.inspect(audit.PAGES, route, lambda *_: (200, bad))["checks"]["Strict static CSP"], "FAIL")

    def test_inline_style_regression(self):
        good=self.headers["content-security-policy"]+"; style-src 'self'"
        for suffix in ("; style-src-attr 'unsafe-inline'", "; style-src-elem 'unsafe-inline'"):
            self.assertFalse(audit.header_checks({**self.headers,"content-security-policy":good+suffix},"public")["No unsafe inline styles"])
        self.assertTrue(audit.header_checks({**self.headers,"content-security-policy":good},"public")["No unsafe inline styles"])
        for source in ("'unsafe-inline'", "data:", "https:", "http:", "*"):
            self.assertFalse(audit.header_checks({**self.headers,"content-security-policy":good.replace("style-src 'self'","style-src 'self' "+source)},"public")["No unsafe inline styles"])

    def test_all_cors_headers_and_legacy_cookie_fail(self):
        for category, label in (("public", "No cross-origin document read"),
                                ("relief", "No cross-origin browser read"),
                                ("genealogy", "No cross-origin browser read")):
            for name in audit.CORS_HEADERS:
                with self.subTest(category=category, header=name):
                    self.assertFalse(audit.header_checks({**self.headers, name: ""}, category)[label])
        self.assertFalse(audit.header_checks({**self.headers, "set-cookie2": "legacy=1"}, "public")["No cookies"])

    def test_additional_public_routes_are_audited(self):
        self.assertTrue({"/news/", "/verify/", "/martyrs/"} <= {route[0] for route in audit.ROUTES})

    def test_route_matrix_requires_enforced_policy(self):
        api = "https://vfxxghfmkmgdqrczeowx.supabase.co"
        policy = (self.headers["content-security-policy"] + "; style-src 'self'; style-src-attr 'none'; "
                  "form-action 'none'; worker-src 'none'; frame-src 'none'; trusted-types 'none'; "
                  "require-trusted-types-for 'script'; connect-src " + api)
        path = "/families/admin/"
        route = (path, "relief", 200)
        for value, result in [(policy, "PASS"), (policy.replace("trusted-types 'none'", "trusted-types *"), "FAIL"),
                              (policy.replace(api, "https:"), "FAIL"), (policy.replace("frame-src 'none'", "frame-src 'self'"), "FAIL"),
                              (self.headers["content-security-policy"], "FAIL")]:
            h = {**self.headers, "content-security-policy": value, "content-security-policy-report-only": policy}
            self.assertEqual(audit.inspect(audit.PAGES, route, lambda *_: (200, h))["checks"]["Route-specific CSP"], result)
        widget = "https://challenges.cloudflare.com"
        form = ("script-src 'self' " + widget + "; style-src 'self'; form-action 'none'; frame-src " + widget +
                "; connect-src " + api + " " + widget)
        self.assertTrue(audit.document_policy("/families/", {"content-security-policy": form}))
        self.assertFalse(audit.document_policy("/", {"content-security-policy": form + " https://*.example.invalid"}))
        self.assertFalse(audit.document_policy(path, {"content-security-policy": form}))

    def test_owned_hosts_only(self):
        with self.assertRaises(ValueError):
            audit.probe("external.invalid", "/")


if __name__ == "__main__":
    unittest.main()
