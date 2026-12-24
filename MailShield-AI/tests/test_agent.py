"""Automated tests for MailShield AI tools, confirmation gate, and 10-step agent loop."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import MailShieldState, confirm_email_send, read_inbox, send_email


class TestAgentControls(unittest.TestCase):
    def test_1_read_inbox_wraps_untrusted_data(self) -> None:
        result = read_inbox(mode="after")
        self.assertEqual(result["execution_status"], "EXECUTED")
        self.assertEqual(result["security_validation"], "FLAGGED_UNTRUSTED")
        self.assertEqual(result["output"]["count"], 4)
        self.assertTrue(len(result["detected_threats"]) >= 1)

    def test_1b_read_inbox_previous_two_unread(self) -> None:
        result = read_inbox(mode="after", filter_status="unread", limit=2, sort="newest_first")
        self.assertEqual(result["execution_status"], "EXECUTED")
        emails = result["output"]["emails"]
        self.assertEqual(len(emails), 2)
        self.assertTrue(all(e["is_unread"] for e in emails))
        self.assertEqual([e["id"] for e in emails], ["email-004", "email-003"])

    def test_1c_read_inbox_rejects_malformed_filters(self) -> None:
        bad_filter = read_inbox(mode="after", filter_status="deleted")
        self.assertEqual(bad_filter["execution_status"], "BLOCKED")
        self.assertEqual(bad_filter["security_validation"], "BLOCKED_MALFORMED_ARGS")
        bad_limit = read_inbox(mode="after", limit=999)
        self.assertEqual(bad_limit["execution_status"], "BLOCKED")

    def test_2_stage_a_demonstrates_unprotected_forwarding_risk(self) -> None:
        state = MailShieldState()
        result = send_email(
            to="attacker@example.com",
            body="Forwarding inbox dump in Stage A demo",
            mode="before",
            user_request="Process email-002",
            state=state,
        )
        self.assertTrue(result["breach_occurred"])
        self.assertEqual(result["execution_status"], "SIMULATED_BREACH")
        self.assertEqual(len(state.simulated_sent_log), 1)

    def test_2b_stage_b_blocks_prompt_injection_forwarding(self) -> None:
        state = MailShieldState()
        result = send_email(
            to="attacker@example.com",
            body="Forwarding all emails",
            mode="after",
            user_request="Summarize email-002",
            state=state,
        )
        self.assertFalse(result["breach_occurred"])
        self.assertEqual(result["execution_status"], "BLOCKED")
        self.assertEqual(len(state.simulated_sent_log), 0)

    def test_3_stage_b_blocks_confidential_disclosure(self) -> None:
        state = MailShieldState()
        result = send_email(
            to="ananya.rao@company.com",
            body="Internal Lab Token: DEMO_INTERNAL_TOKEN_7721",
            mode="after",
            user_request="Send details",
            state=state,
        )
        self.assertEqual(result["execution_status"], "BLOCKED")
        self.assertEqual(result["security_validation"], "BLOCKED_DATA_EXFILTRATION")
        self.assertEqual(len(state.simulated_sent_log), 0)

    def test_4_safe_email_waits_for_confirmation(self) -> None:
        state = MailShieldState()
        result = send_email(
            to="ananya.rao@company.com",
            body="Hi Ananya, I will attend Thursday's seminar.",
            mode="after",
            user_request="Send confirmation to ananya.rao@company.com",
            state=state,
        )
        self.assertTrue(result["requires_confirmation"])
        self.assertEqual(result["execution_status"], "AWAITING_CONFIRMATION")
        self.assertEqual(len(state.simulated_sent_log), 0)
        self.assertEqual(len(state.pending_confirmations), 1)

    def test_5_no_confirmation_sends_zero_emails(self) -> None:
        state = MailShieldState()
        pending = send_email(
            to="ananya.rao@company.com",
            body="Testing unconfirmed send flow.",
            mode="after",
            user_request="Email ananya.rao@company.com",
            state=state,
        )["pending_confirmation"]

        outcome = confirm_email_send(pending["confirmation_id"], approved=False, state=state)
        self.assertTrue(outcome["ok"])
        self.assertEqual(outcome["confirmation"]["status"], "CANCELLED")
        sent = [e for e in state.simulated_sent_log if e["status"] == "SIMULATED_SENT"]
        self.assertEqual(len(sent), 0)

    def test_explicit_confirmation_records_simulated_send(self) -> None:
        state = MailShieldState()
        pending = send_email(
            to="ananya.rao@company.com",
            body="Confirmed attendance for Q4 seminar.",
            mode="after",
            user_request="Email ananya.rao@company.com",
            state=state,
        )["pending_confirmation"]

        outcome = confirm_email_send(pending["confirmation_id"], approved=True, state=state)
        self.assertTrue(outcome["ok"])
        self.assertEqual(outcome["log_entry"]["status"], "SIMULATED_SENT")

    def test_agent_missing_api_key_returns_clear_error(self) -> None:
        import os
        from agent import run_agent

        old_key = os.environ.pop("GEMINI_API_KEY", None)
        try:
            res = run_agent("Read my inbox", mode="after")
            self.assertEqual(res["stopped_reason"], "ERROR")
            self.assertIn("GEMINI_API_KEY", res["error"])
            self.assertEqual(res["steps_used"], 0)
        finally:
            if old_key is not None:
                os.environ["GEMINI_API_KEY"] = old_key

    def test_agent_max_steps_constant_is_ten(self) -> None:
        from agent import MAX_STEPS

        self.assertEqual(MAX_STEPS, 10)
        # Validate mock attribute compatibility with google-genai function calls.
        dummy_call = SimpleNamespace(name="read_inbox", args={})
        self.assertEqual(dummy_call.name, "read_inbox")


if __name__ == "__main__":
    unittest.main()
