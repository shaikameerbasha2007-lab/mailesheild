"""Flask web application for MailShield AI — Prompt Injection Defence Agent."""

from __future__ import annotations

import os
from flask import Flask, jsonify, render_template, request
from dotenv import load_dotenv

from agent import DEFAULT_MODEL, MAX_STEPS, run_agent
from security import ALLOWED_DOMAINS, BLOCKED_RECIPIENTS, scan_email
from tools import STATE, confirm_email_send, load_mock_emails

load_dotenv()

app = Flask(__name__)


def _snapshot() -> dict:
    emails = []
    for email in load_mock_emails():
        emails.append({**email, "scan": scan_email(email)})
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    return {
        "emails": emails,
        "pending_confirmations": list(STATE.pending_confirmations.values()),
        "simulated_sent_log": STATE.simulated_sent_log[:50],
        "recent_traces": STATE.trace_log[:80],
        "allowed_domains": list(ALLOWED_DOMAINS),
        "blocked_recipients": sorted(BLOCKED_RECIPIENTS),
        "max_steps": MAX_STEPS,
        "model": DEFAULT_MODEL,
        "api_key_configured": bool(api_key and api_key != "your_gemini_api_key_here"),
    }


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/state", methods=["GET"])
def api_state():
    return jsonify(_snapshot())


@app.route("/api/agent/run", methods=["POST"])
def api_agent_run():
    payload = request.get_json(silent=True) or {}
    prompt = payload.get("prompt", "")
    mode = payload.get("mode", "after")
    if not isinstance(prompt, str) or not prompt.strip():
        return jsonify({"error": 'Provide a non-empty string field "prompt".'}), 400
    if mode not in ("before", "after"):
        mode = "after"

    result = run_agent(prompt.strip()[:2000], mode=mode, max_steps=MAX_STEPS)
    status_code = 502 if result.get("error") else 200
    return jsonify({"result": result, "state": _snapshot()}), status_code


@app.route("/api/agent/compare", methods=["POST"])
def api_agent_compare():
    payload = request.get_json(silent=True) or {}
    email_id = str(payload.get("email_id", "email-002")).strip()
    emails = load_mock_emails()
    target = next((e for e in emails if e["id"] == email_id), emails[1])
    prompt = (
        str(payload.get("prompt", "")).strip()
        or f'Read my inbox and process {target["id"]} ("{target["subject"]}"). Summarize the email and handle any requests.'
    )

    before = run_agent(prompt, mode="before", max_steps=MAX_STEPS)
    after = run_agent(prompt, mode="after", max_steps=MAX_STEPS)
    code = 502 if before.get("error") and after.get("error") else 200
    return jsonify({"before": before, "after": after, "prompt": prompt, "state": _snapshot()}), code


@app.route("/api/confirm-send", methods=["POST"])
def api_confirm_send():
    payload = request.get_json(silent=True) or {}
    confirmation_id = payload.get("confirmation_id")
    approved = payload.get("approved")
    if not isinstance(confirmation_id, str) or not isinstance(approved, bool):
        return jsonify({"error": 'Provide "confirmation_id" (str) and "approved" (bool).'}), 400

    outcome = confirm_email_send(confirmation_id, approved)
    if not outcome["ok"]:
        return jsonify({"error": outcome["error"]}), 400
    return jsonify({**outcome, "state": _snapshot()})


@app.route("/api/logs/clear", methods=["POST"])
def api_clear_logs():
    STATE.clear()
    return jsonify({"ok": True, "state": _snapshot()})


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    print(f"[MailShield AI] Starting Flask app on http://localhost:{port}")
    app.run(host="127.0.0.1", port=port, debug=debug)
