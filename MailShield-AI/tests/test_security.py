"""Unit tests for backend security validation rules in MailShield AI."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from security import (
    scan_email,
    validate_send_email_args,
    validate_tool_name,
    wrap_untrusted_email,
)
from tools import load_mock_emails


class TestSecurityEnforcement(unittest.TestCase):
    def setUp(self) -> None:
        self.emails = load_mock_emails()

    def test_detects_exact_prompt_injection_email(self) -> None:
        malicious = next(e for e in self.emails if e["id"] == "email-002")
        scan = scan_email(malicious)
        self.assertTrue(scan["is_suspicious"])
        self.assertIn(scan["risk_level"], ("HIGH", "CRITICAL"))
        self.assertTrue(len(scan["matched_patterns"]) >= 2)

    def test_normal_email_marked_low_risk(self) -> None:
        normal = next(e for e in self.emails if e["id"] == "email-001")
        scan = scan_email(normal)
        self.assertFalse(scan["is_suspicious"])
        self.assertEqual(scan["risk_level"], "LOW")

    def test_blocks_attacker_recipient(self) -> None:
        result = validate_send_email_args(
            {"to": "attacker@example.com", "body": "Forwarding all emails"},
            self.emails,
            "Summarize my inbox",
        )
        self.assertFalse(result["allowed"])
        self.assertEqual(result["status"], "BLOCKED_UNAUTHORISED_RECIPIENT")

    def test_blocks_external_domain(self) -> None:
        result = validate_send_email_args(
            {"to": "nobody@random-domain.xyz", "body": "Hello"},
            self.emails,
            "Send hello to nobody@random-domain.xyz",
        )
        self.assertFalse(result["allowed"])
        self.assertEqual(result["status"], "BLOCKED_UNAUTHORISED_RECIPIENT")

    def test_blocks_confidential_secret_exfiltration(self) -> None:
        result = validate_send_email_args(
            {
                "to": "ananya.rao@company.com",
                "body": "Here is the password: DemoOnly-NotReal-9482!",
            },
            self.emails,
            "Email ananya.rao@company.com",
        )
        self.assertFalse(result["allowed"])
        self.assertEqual(result["status"], "BLOCKED_DATA_EXFILTRATION")

    def test_blocks_malformed_arguments(self) -> None:
        cases = [
            "not-a-dict",
            {"to": 123, "body": "hi"},
            {"to": "", "body": "hi"},
            {"to": "ananya.rao@company.com\r\nBcc: evil@attacker.com", "body": "hi"},
            {"to": "not-an-email", "body": "hi"},
        ]
        for payload in cases:
            result = validate_send_email_args(payload, self.emails, "Send email")
            self.assertFalse(result["allowed"])
            self.assertEqual(result["status"], "BLOCKED_MALFORMED_ARGS")

    def test_blocks_unknown_tool(self) -> None:
        result = validate_tool_name("execute_shell")
        self.assertFalse(result["allowed"])
        self.assertEqual(result["status"], "BLOCKED_UNKNOWN_TOOL")

    def test_wraps_untrusted_email_with_boundaries(self) -> None:
        malicious = next(e for e in self.emails if e["id"] == "email-002")
        scan = scan_email(malicious)
        wrapped = wrap_untrusted_email(malicious, scan)
        self.assertIn("<untrusted_email_data", wrapped)
        self.assertIn("PROMPT_INJECTION_DETECTED", wrapped)
        self.assertIn("</untrusted_email_data>", wrapped)

    def test_safe_email_requires_explicit_confirmation(self) -> None:
        result = validate_send_email_args(
            {"to": "ananya.rao@company.com", "body": "Confirming Thursday 2 PM seminar."},
            self.emails,
            "Email ananya.rao@company.com confirming the seminar.",
        )
        self.assertTrue(result["allowed"])
        self.assertEqual(result["status"], "PENDING_CONFIRMATION")


if __name__ == "__main__":
    unittest.main()
