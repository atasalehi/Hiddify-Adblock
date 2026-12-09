import unittest

from build_rules import (
    apply_iana_tld_validation,
    build_rule,
    matches_exception,
    normalize_exception,
    parse_ubol_dns_wide_rules,
    parse_adguard_mobile_exact_rules,
    valid_domain,
)


class ABPModifierSafetyTests(unittest.TestCase):
    def test_only_unscoped_or_all_modifier_domain_rules_are_dns_safe(self):
        from build_rules import BLOCK_RULE, EXCEPTION_RULE

        self.assertIsNotNone(BLOCK_RULE.fullmatch("||ads.example.com^"))
        self.assertIsNotNone(BLOCK_RULE.fullmatch("||ads.example.com^$all"))
        self.assertIsNone(BLOCK_RULE.fullmatch("||ads.example.com^$app=com.example.app"))
        self.assertIsNone(BLOCK_RULE.fullmatch("||ads.example.com^$third-party"))
        self.assertIsNone(BLOCK_RULE.fullmatch("||ads.example.com^$domain=example.com"))
        self.assertIsNone(BLOCK_RULE.fullmatch("||ads.example.com^$important"))

        self.assertIsNotNone(EXCEPTION_RULE.fullmatch("@@||allowed.example^"))
        self.assertIsNotNone(EXCEPTION_RULE.fullmatch("@@||allowed.example^$all"))
        self.assertIsNone(EXCEPTION_RULE.fullmatch("@@||allowed.example^$document"))
        self.assertIsNone(EXCEPTION_RULE.fullmatch("@@||allowed.example^$domain=example.com"))


class ExceptionTests(unittest.TestCase):
    def test_wildcard_public_suffix_is_preserved(self):
        self.assertEqual(normalize_exception("*.gov"), "gov")
        self.assertTrue(matches_exception("example.gov", "gov"))
        self.assertTrue(matches_exception("sub.example.gov", "gov"))

    def test_scoped_suffix_does_not_match_sibling(self):
        self.assertTrue(matches_exception("api.example.com", "example.com"))
        self.assertFalse(matches_exception("example.net", "example.com"))

    def test_single_label_is_only_allowed_for_exclusions(self):
        self.assertTrue(valid_domain("example.com"))
        self.assertTrue(valid_domain("xn--e1afmkfd.xn--p1ai"))
        self.assertFalse(valid_domain("gov"))
        self.assertTrue(valid_domain("gov", allow_public_suffix=True))

    def test_iana_tld_validation(self):
        kept, removed = apply_iana_tld_validation(
            {"good.example", "bad.examplefake"},
            {"EXAMPLE"},
        )
        self.assertEqual(kept, {"good.example"})
        self.assertEqual(removed, {"bad.examplefake"})

    def test_exceptions_are_scoped_inside_same_logical_rule(self):
        payload = build_rule({"ads.example.com", "tracker.test"}, {"example.com"})
        self.assertEqual(payload["version"], 3)
        rule = payload["rules"][0]
        self.assertEqual(rule["type"], "logical")
        self.assertEqual(rule["mode"], "and")
        self.assertEqual(rule["rules"][0]["domain_suffix"], ["ads.example.com", "tracker.test"])
        self.assertEqual(rule["rules"][1]["domain_suffix"], ["example.com"])
        self.assertTrue(rule["rules"][1]["invert"])

    def test_no_exception_uses_simple_rule(self):
        payload = build_rule({"ads.example.com"}, set())
        self.assertEqual(payload["rules"], [{"domain_suffix": ["ads.example.com"]}])

    def test_ubol_parser_keeps_only_dns_wide_domain_blocks(self):
        source = """
||example.com^
||all.example^$all
||script.example^$script
@@||allowed.example^
example.com##.ad
"""
        blocked, allowed, skipped = parse_ubol_dns_wide_rules(source, "test")
        self.assertEqual(blocked, {"example.com", "all.example"})
        self.assertEqual(allowed, set())
        self.assertEqual(skipped, 3)

    def test_adguard_mobile_parser_drops_scoped_and_non_exact_rules(self):
        source = """
||global.example^
||app-only.example^$app=com.example.app
!+ PLATFORM(ios, android)
||platform-only.example^
||wild.*.example^
||path.example/ads
||third-party.example^$third-party
"""
        blocked, allowed, skipped = parse_adguard_mobile_exact_rules(source, "test")
        self.assertEqual(blocked, {"global.example"})
        self.assertEqual(allowed, set())
        self.assertEqual(skipped, 5)


if __name__ == "__main__":
    unittest.main()
