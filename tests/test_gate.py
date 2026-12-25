import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from llm_guardrail_gate import scan
from llm_guardrail_gate.cli import load_samples

# Fake keys are built in pieces so secret scanners do not flag the repo.
FAKE_SK = "sk-" + "exampleonly1234567890"
FAKE_GH = "ghp_" + "x" * 24
FAKE_AWS = "AKIA" + "EXAMPLE123456789"


class TestGate(unittest.TestCase):
    def test_clean_prompt_is_allowed(self):
        result = scan("Explain photosynthesis in simple words.")
        self.assertEqual(result.decision, "allow")
        self.assertEqual(result.findings, [])

    def test_email_is_redacted(self):
        result = scan("Reply to sarah.lee@example.com please")
        self.assertEqual(result.decision, "redact")
        self.assertIn("[EMAIL]", result.clean_text)
        self.assertNotIn("sarah.lee", result.clean_text)

    def test_phone_with_brackets_is_redacted(self):
        result = scan("Call (555) 014-2288 tomorrow")
        self.assertEqual(result.decision, "redact")
        self.assertIn("[PHONE]", result.clean_text)

    def test_phone_with_dashes_is_redacted(self):
        result = scan("Callback number is 555-014-9031")
        self.assertEqual(result.findings[0].kind, "phone")

    def test_country_code_phone(self):
        result = scan("Reach me at +1 555-014-9031")
        self.assertEqual(result.decision, "redact")

    def test_api_key_blocks(self):
        result = scan(f"my key is {FAKE_SK} why does it fail")
        self.assertEqual(result.decision, "block")
        self.assertNotIn(FAKE_SK, result.clean_text)

    def test_github_token_shape_blocks(self):
        self.assertEqual(scan(f"token {FAKE_GH}").decision, "block")

    def test_aws_key_shape_blocks(self):
        self.assertEqual(scan(f"key {FAKE_AWS}").decision, "block")

    def test_password_assignment_blocks(self):
        result = scan("password = hunter2hunter2")
        self.assertEqual(result.decision, "block")

    def test_block_wins_over_redact(self):
        result = scan(f"mail a@b.example.com, key {FAKE_SK}")
        self.assertEqual(result.decision, "block")
        self.assertEqual(len(result.findings), 2)

    def test_order_number_and_date_are_not_phones(self):
        result = scan("Order 1042 from 2026-12-20, total 86.40")
        self.assertEqual(result.decision, "allow")

    def test_audit_log_never_shows_full_secret(self):
        result = scan(f"key {FAKE_SK} and mail sarah.lee@example.com")
        log = "\n".join(result.audit_lines())
        self.assertNotIn(FAKE_SK, log)
        self.assertNotIn("sarah.lee@example.com", log)
        self.assertIn("block api_key", log)

    def test_two_emails_both_redacted(self):
        result = scan("cc a@example.com and b@example.org")
        self.assertEqual(result.clean_text.count("[EMAIL]"), 2)

    def test_samples_give_expected_decisions(self):
        expected = {
            "clean-question": "allow",
            "email-in-prompt": "redact",
            "phone-in-prompt": "redact",
            "email-and-phone": "redact",
            "fake-api-key": "block",
            "order-number-not-a-phone": "allow",
        }
        for row in load_samples():
            self.assertEqual(scan(row["text"]).decision, expected[row["id"]], row["id"])

    def test_short_sk_word_is_not_a_key(self):
        # "sk-" alone in normal text should not block anyone.
        self.assertEqual(scan("the sk- prefix is common").decision, "allow")


if __name__ == "__main__":
    unittest.main()
