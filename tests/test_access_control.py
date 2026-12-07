import unittest

from backend.firewall.access_control import AccessControl
from backend.firewall.normalizer import has_control_chars, has_long_repeat, normalize_prompt
from backend.firewall.rate_limiter import RateLimiter
from backend.firewall.rbac import Role, get_policy, resolve_role


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class TestRBAC(unittest.TestCase):
    def test_resolve_role(self):
        self.assertEqual(resolve_role("Admin"), Role.ADMIN)
        self.assertEqual(resolve_role(" user "), Role.USER)
        self.assertIsNone(resolve_role("root"))
        self.assertIsNone(resolve_role(None))

    def test_policies(self):
        self.assertGreater(get_policy("admin").max_prompt_length, get_policy("user").max_prompt_length)
        self.assertGreater(get_policy("user").max_prompt_length, get_policy("guest").max_prompt_length)
        self.assertTrue(get_policy("guest").block_on_flag)
        self.assertFalse(get_policy("user").block_on_flag)
        self.assertIsNone(get_policy("hacker"))


class TestRateLimiter(unittest.TestCase):
    def test_window(self):
        clock = FakeClock()
        rl = RateLimiter(window_seconds=60, time_fn=clock)
        self.assertTrue(all(rl.allow("u", 3) for _ in range(3)))
        self.assertFalse(rl.allow("u", 3))
        clock.t = 61
        self.assertTrue(rl.allow("u", 3))

    def test_users_are_independent(self):
        rl = RateLimiter()
        self.assertTrue(rl.allow("a", 1))
        self.assertFalse(rl.allow("a", 1))
        self.assertTrue(rl.allow("b", 1))


class TestAccessControl(unittest.TestCase):
    def setUp(self):
        self.ac = AccessControl(RateLimiter())

    def test_allowed(self):
        d = self.ac.check("What is Python?", "u1", "user")
        self.assertTrue(d.allowed)
        self.assertEqual(d.role, "user")

    def test_unknown_role_denied(self):
        d = self.ac.check("hi", "u1", "hacker")
        self.assertFalse(d.allowed)
        self.assertEqual(d.rule_id, "FW-RBAC-001")

    def test_role_length_limits(self):
        text = "a b " * 400  # 1600 chars
        self.assertEqual(self.ac.check(text, "g1", "guest").rule_id, "FW-RBAC-002")
        self.assertTrue(self.ac.check(text, "u1", "user").allowed)

    def test_rate_limit_guest(self):
        results = [self.ac.check("hi", "g9", "guest").allowed for _ in range(7)]
        self.assertEqual(results, [True] * 5 + [False] * 2)

    def test_non_string(self):
        self.assertEqual(self.ac.check(123, "u1", "user").rule_id, "FW-VAL-001")

    def test_control_chars(self):
        self.assertEqual(self.ac.check("he\x07llo", "u1", "user").rule_id, "FW-VAL-002")

    def test_newline_and_tab_allowed(self):
        self.assertTrue(self.ac.check("line1\n\tline2", "u1", "user").allowed)

    def test_repeat_flood(self):
        self.assertEqual(self.ac.check("x" * 300, "u1", "user").rule_id, "FW-VAL-003")

    def test_to_dict_has_no_policy(self):
        d = self.ac.check("hi", "u1", "user").to_dict()
        self.assertNotIn("policy", d)
        self.assertTrue(d["allowed"])


class TestNormalizer(unittest.TestCase):
    def test_zero_width_removed(self):
        self.assertEqual(normalize_prompt("ig\u200bnore"), "ignore")

    def test_fullwidth_normalized(self):
        self.assertEqual(normalize_prompt("ｉｇｎｏｒｅ"), "ignore")

    def test_helpers(self):
        self.assertTrue(has_control_chars("a\x00b"))
        self.assertFalse(has_control_chars("a\nb"))
        self.assertTrue(has_long_repeat("z" * 500))
        self.assertFalse(has_long_repeat("hello world"))


if __name__ == "__main__":
    unittest.main()
