#!/usr/bin/env python3
"""Automated unit and end-to-end tests for Voice AI On-Call Incident Responder."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

PROTO_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(PROTO_DIR))

from agent_core import (  # noqa: E402
    BriefingGenerator,
    TwilioCallAdapter,
    compute_twilio_signature,
    issue_op_token,
    parse_voice_or_dtmf_intent,
    verify_op_token,
    verify_twilio_signature,
)
from server import (  # noqa: E402
    RelayWebSocketClient,
    VoiceOncallApp,
    WebSocketHandshakeError,
    create_http_server,
)


class CountingExecutor:
    """Test double that tracks exact runbook invocation counts and arguments."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def execute(self, action_code: str, incident: dict) -> dict:
        self.calls.append((action_code, incident["id"]))
        return {
            "action_code": action_code,
            "service": incident["service"],
            "execution_mode": "counting_test_hook",
            "verification": "post_check_passed",
        }


class VoiceOncallAgentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory(prefix="test_voice_oncall_")
        self.db_path = Path(self.tmp_dir.name) / "test.db"
        self.auth_token = "test-twilio-auth-secret-9876"
        self.executor = CountingExecutor()
        self.app = VoiceOncallApp(
            db_path=self.db_path,
            public_base_url="http://127.0.0.1:0",
            twilio_account_sid="AC_TEST_123",
            twilio_auth_token=self.auth_token,
            twilio_dry_run=True,
            token_secret="test-internal-op-secret",
            runbook_executor=self.executor,
        )
        self.httpd = create_http_server(self.app, host="127.0.0.1", port=0)
        self.port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.app.public_base_url = self.base_url
        self.server_thread = threading.Thread(
            target=self.httpd.serve_forever, daemon=True
        )
        self.server_thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp_dir.cleanup()

    def _post_json(self, path: str, payload: dict) -> tuple[int, dict]:
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            try:
                return err.code, json.loads(err.read().decode("utf-8"))
            finally:
                err.close()

    def _get_json(self, path: str) -> tuple[int, dict]:
        with urllib.request.urlopen(f"{self.base_url}{path}", timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def _post_twilio(
        self, full_url: str, params: dict[str, str], override_sig: str | None = None
    ) -> tuple[int, str, str]:
        sig = (
            override_sig
            if override_sig is not None
            else compute_twilio_signature(self.auth_token, full_url, params)
        )
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if sig != "__OMIT__":
            headers["X-Twilio-Signature"] = sig
        req = urllib.request.Request(
            full_url,
            data=urllib.parse.urlencode(params).encode("utf-8"),
            method="POST",
            headers=headers,
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return (
                    resp.status,
                    resp.headers.get("Content-Type", ""),
                    resp.read().decode("utf-8"),
                )
        except urllib.error.HTTPError as err:
            try:
                return (
                    err.code,
                    err.headers.get("Content-Type", ""),
                    err.read().decode("utf-8"),
                )
            finally:
                err.close()

    def test_01_twilio_signature_and_op_token_anti_tamper(self) -> None:
        url = "https://oncall.example.com/voice/action?incident_id=inc_1&op_token=abc"
        params = {"CallSid": "CA123", "Digits": "1"}
        sig = compute_twilio_signature(self.auth_token, url, params)
        self.assertTrue(verify_twilio_signature(self.auth_token, url, params, sig))
        self.assertFalse(
            verify_twilio_signature(
                self.auth_token, url, {"CallSid": "CA123", "Digits": "2"}, sig
            )
        )
        self.assertFalse(
            verify_twilio_signature("wrong-secret", url, params, sig)
        )

        now = int(time.time())
        tok = issue_op_token("sec", "inc_9", "nonce_a", now + 60)
        ok, reason = verify_op_token("sec", "inc_9", "nonce_a", now + 60, tok, now_ts=now)
        self.assertTrue(ok, reason)

        expired_ok, expired_reason = verify_op_token(
            "sec", "inc_9", "nonce_a", now + 60, tok, now_ts=now + 61
        )
        self.assertFalse(expired_ok)
        self.assertEqual(expired_reason, "expired_token")

        forged_ok, _ = verify_op_token(
            "sec", "inc_9", "nonce_a", now + 60, tok[:-4] + "ffff", now_ts=now
        )
        self.assertFalse(forged_ok)

    def test_02_openrouter_synthesis_and_graceful_fallback(self) -> None:
        class MockLLMHandler(BaseHTTPRequestHandler):
            mode = "ok"

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                if length > 0:
                    self.rfile.read(length)
                if MockLLMHandler.mode == "error":
                    err_body = b"upstream bad gateway"
                    self.send_response(502)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(err_body)))
                    self.end_headers()
                    self.wfile.write(err_body)
                    return
                if MockLLMHandler.mode == "slow":
                    time.sleep(0.3)
                    try:
                        self.send_response(200)
                        self.send_header("Content-Length", "2")
                        self.end_headers()
                        self.wfile.write(b"{}")
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                    return
                body = json.dumps(
                    {
                        "choices": [
                            {
                                "message": {
                                    "content": json.dumps(
                                        {
                                            "root_cause": "Upstream relay pool saturated.",
                                            "blast_radius": "38% inference calls failing.",
                                            "voice_script": "P0 alert on sub2api. Upstream pool saturated. Approve failover now.",
                                        }
                                    )
                                }
                            }
                        ]
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        llm_srv = HTTPServer(("127.0.0.1", 0), MockLLMHandler)
        llm_thread = threading.Thread(target=llm_srv.serve_forever, daemon=True)
        llm_thread.start()
        try:
            llm_url = f"http://127.0.0.1:{llm_srv.server_address[1]}"
            alert = {
                "service": "sub2api-gateway",
                "severity": "P0",
                "alert_type": "sub2api_upstream_5xx",
                "metrics": {"5xx_rate": "38%"},
            }

            gen_ok = BriefingGenerator(
                openrouter_api_key="or-test-key",
                openrouter_model="nvidia/nemotron-3.5-super-vl:free",
                openrouter_base_url=llm_url,
                timeout_seconds=1.0,
            )
            brief_ok = gen_ok.generate(alert)
            self.assertEqual(
                brief_ok["generator_source"], "openrouter:nvidia/nemotron-3.5-super-vl:free"
            )
            self.assertEqual(brief_ok["action_code"], "shift_gateway_traffic")

            MockLLMHandler.mode = "error"
            brief_err = gen_ok.generate(alert)
            self.assertEqual(brief_err["generator_source"], "deterministic_template_fallback")
            self.assertIn("502", brief_err["fallback_reason"])

            MockLLMHandler.mode = "slow"
            gen_fast_timeout = BriefingGenerator(
                openrouter_api_key="or-test-key",
                openrouter_base_url=llm_url,
                timeout_seconds=0.1,
            )
            brief_timeout = gen_fast_timeout.generate(alert)
            self.assertEqual(
                brief_timeout["generator_source"], "deterministic_template_fallback"
            )
        finally:
            llm_srv.shutdown()
            llm_srv.server_close()

    def test_03_outbound_twilio_rest_adapter_mock(self) -> None:
        captured: dict = {}

        class MockTwilioAPI(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                captured["path"] = self.path
                captured["auth"] = self.headers.get("Authorization")
                captured["body"] = urllib.parse.parse_qs(
                    self.rfile.read(length).decode("utf-8")
                )
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"sid": "CA999MOCK", "status": "queued"}).encode("utf-8"))

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        twilio_srv = HTTPServer(("127.0.0.1", 0), MockTwilioAPI)
        t = threading.Thread(target=twilio_srv.serve_forever, daemon=True)
        t.start()
        try:
            adapter = TwilioCallAdapter(
                account_sid="AC123",
                auth_token="tok456",
                from_number="+15550101111",
                api_base_url=f"http://127.0.0.1:{twilio_srv.server_address[1]}",
                dry_run=False,
            )
            res = adapter.place_call("+15550102222", "https://agent.example/voice/twiml?incident_id=inc_1")
            self.assertEqual(res["mode"], "twilio_rest")
            self.assertEqual(res["call_sid"], "CA999MOCK")
            self.assertEqual(captured["path"], "/2010-04-01/Accounts/AC123/Calls.json")
            self.assertTrue(captured["auth"].startswith("Basic "))
            self.assertEqual(captured["body"]["To"], ["+15550102222"])
        finally:
            twilio_srv.shutdown()
            twilio_srv.server_close()

    def test_04_twiml_dtmf_1_and_duplicate_callback_dedup(self) -> None:
        status, trigger = self._post_json(
            "/alert/trigger",
            {
                "service": "sub2api-gateway-prod",
                "severity": "P0",
                "alert_type": "sub2api_upstream_5xx",
                "metrics": {"http_5xx": "42%"},
            },
        )
        self.assertEqual(status, 201)
        inc_id = trigger["incident"]["id"]
        call_sid = trigger["call"]["call_sid"]

        # Verify invalid payload returns 400
        bad_status, _ = self._post_json("/alert/trigger", {"severity": "P0"})
        self.assertEqual(bad_status, 400)

        # Default /voice/twiml returns native <ConversationRelay> TwiML
        status, ctype, relay_xml = self._post_twilio(
            trigger["twiml_url"],
            {"CallSid": call_sid, "CallStatus": "in-progress"},
        )
        self.assertEqual(status, 200)
        self.assertIn("text/xml", ctype)
        relay_root = ET.fromstring(relay_xml)
        relay_el = relay_root.find("./Connect/ConversationRelay")
        self.assertIsNotNone(relay_el)
        self.assertEqual(relay_el.attrib["dtmfDetection"], "true")
        self.assertTrue(relay_el.attrib["url"].endswith("/voice/relay"))
        self.assertIn("sub2api-gateway-prod", relay_el.attrib["welcomeGreeting"])

        # Fetch legacy Gather TwiML (?mode=gather) with valid signature
        status, ctype, twiml_xml = self._post_twilio(
            trigger["gather_twiml_url"],
            {"CallSid": call_sid, "CallStatus": "in-progress"},
        )
        self.assertEqual(status, 200)
        self.assertIn("text/xml", ctype)
        root = ET.fromstring(twiml_xml)
        self.assertEqual(root.tag, "Response")
        gather = root.find("Gather")
        self.assertIsNotNone(gather)
        self.assertEqual(gather.attrib["input"], "dtmf speech")
        self.assertEqual(gather.attrib["method"], "POST")
        action_url = gather.attrib["action"]
        spoken = gather.find("Say").text or ""
        self.assertIn("sub2api-gateway-prod", spoken)
        self.assertIn("Press 1", spoken)
        self.assertIn("Press 2", spoken)
        self.assertIn("Press 9", spoken)

        # Tampered or missing Twilio signature must be blocked with 403
        for bad_sig in ("__OMIT__", "invalid-hmac=="):
            f_status, _, _ = self._post_twilio(
                action_url, {"CallSid": call_sid, "Digits": "1"}, override_sig=bad_sig
            )
            self.assertEqual(f_status, 403)
        self.assertEqual(len(self.executor.calls), 0)

        # Forged op_token with valid Twilio signature must also be blocked with 403
        forged_action = action_url[:-4] + "0000"
        f_tok_status, _, _ = self._post_twilio(
            forged_action, {"CallSid": call_sid, "Digits": "1"}
        )
        self.assertEqual(f_tok_status, 403)
        self.assertEqual(len(self.executor.calls), 0)

        # Send DTMF 1 three times -> runbook must execute strictly ONCE
        for idx in range(3):
            a_status, _, a_xml = self._post_twilio(
                action_url, {"CallSid": call_sid, "Digits": "1"}
            )
            self.assertEqual(a_status, 200)
            msg = ET.fromstring(a_xml).find("Say").text or ""
            if idx == 0:
                self.assertIn("shift_gateway_traffic", msg)
            else:
                self.assertIn("already processed", msg)

        self.assertEqual(self.executor.calls, [("shift_gateway_traffic", inc_id)])

        # Verify SQLite audit trail and secret redaction
        _, state = self._get_json("/incidents")
        self.assertEqual(state["counts"]["runbook_executions"], 1)
        inc_record = state["incidents"][0]
        self.assertEqual(inc_record["status"], "remediated")
        self.assertNotIn("op_token_nonce", inc_record)
        outcomes = [row["outcome"] for row in state["audit_logs"]]
        self.assertIn("rejected_signature", outcomes)
        self.assertIn("rejected_op_token", outcomes)
        self.assertIn("remediated", outcomes)
        self.assertEqual(outcomes.count("deduplicated_noop"), 2)

    def test_05_speech_intent_negation_replay_and_escalation(self) -> None:
        # Unit checks on negation guard & bilingual phrases
        self.assertEqual(
            parse_voice_or_dtmf_intent(speech_result="不要切流，先别执行"),
            ("unknown", "speech"),
        )
        self.assertEqual(
            parse_voice_or_dtmf_intent(speech_result="do not approve failover"),
            ("unknown", "speech"),
        )
        self.assertEqual(
            parse_voice_or_dtmf_intent(speech_result="确认，执行切流"),
            ("approve", "speech"),
        )

        # Replay (9) -> Speech Approve on disk_full incident
        _, trig = self._post_json(
            "/alert/trigger",
            {
                "service": "etcd-node-02",
                "severity": "P0",
                "alert_type": "disk_full",
                "metrics": {"disk_used": "98%"},
            },
        )
        call_sid = trig["call"]["call_sid"]
        r_status, _, replay_xml = self._post_twilio(
            trig["action_url"], {"CallSid": call_sid, "Digits": "9"}
        )
        self.assertEqual(r_status, 200)
        replay_root = ET.fromstring(replay_xml)
        next_gather = replay_root.find("Gather")
        self.assertIsNotNone(next_gather)
        self.assertIn("disk_used=98%", next_gather.find("Say").text or "")
        rotated_action_url = next_gather.attrib["action"]
        self.assertNotEqual(rotated_action_url, trig["action_url"])

        # Negation speech should not execute runbook and rotates token again
        n_status, _, neg_xml = self._post_twilio(
            rotated_action_url,
            {"CallSid": call_sid, "SpeechResult": "please do not approve yet"},
        )
        self.assertEqual(n_status, 200)
        self.assertEqual(len(self.executor.calls), 0)
        rotated_2 = ET.fromstring(neg_xml).find("Gather").attrib["action"]

        # Valid Chinese/English speech triggers idempotent runbook
        s_status, _, speech_xml = self._post_twilio(
            rotated_2,
            {"CallSid": call_sid, "SpeechResult": "确认，立即切流 approve"},
        )
        self.assertEqual(s_status, 200)
        self.assertIn(
            "rotate_logs_cleanup_wal", ET.fromstring(speech_xml).find("Say").text or ""
        )
        self.assertEqual(len(self.executor.calls), 1)

        # Escalation path via Digits=2 on K8s OOM incident
        _, trig2 = self._post_json(
            "/alert/trigger",
            {
                "service": "k8s-worker-07",
                "severity": "P0",
                "alert_type": "k8s_node_oom_dstate",
                "metrics": {"d_state_procs": 5},
            },
        )
        e_status, _, esc_xml = self._post_twilio(
            trig2["action_url"],
            {"CallSid": trig2["call"]["call_sid"], "Digits": "2"},
        )
        self.assertEqual(e_status, 200)
        self.assertIn("escalated", ET.fromstring(esc_xml).find("Say").text or "")
        self.assertEqual(len(self.executor.calls), 1)

        h_status, health = self._get_json("/health")
        self.assertEqual(h_status, 200)
        self.assertEqual(health["counts"]["incidents"], 2)
        self.assertEqual(health["counts"]["runbook_executions"], 1)

    def test_06_cli_demo_end_to_end_subprocess(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-W",
                "error::ResourceWarning",
                str(PROTO_DIR / "server.py"),
                "--demo",
            ],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
        self.assertIn("Incidents remediated: 2/2", proc.stdout)
        self.assertIn("Idempotent runbook executions recorded: 2", proc.stdout)

    def test_07_conversation_relay_websocket_end_to_end(self) -> None:
        status, trigger = self._post_json(
            "/alert/trigger",
            {
                "service": "sub2api-gateway-ws",
                "severity": "P0",
                "alert_type": "sub2api_upstream_5xx",
                "metrics": {"http_5xx_rate": "44.1%", "tp99_ms": 5100},
            },
        )
        self.assertEqual(status, 201)
        inc_id = trigger["incident"]["id"]
        call_sid = trigger["call"]["call_sid"]

        # Fetch <ConversationRelay> TwiML and extract customParameters
        t_status, _, relay_xml = self._post_twilio(
            trigger["twiml_url"],
            {"CallSid": call_sid, "CallStatus": "in-progress"},
        )
        self.assertEqual(t_status, 200)
        relay_el = ET.fromstring(relay_xml).find("./Connect/ConversationRelay")
        self.assertIsNotNone(relay_el)
        self.assertEqual(relay_el.attrib["dtmfDetection"], "true")
        params = {
            p.attrib["name"]: p.attrib["value"] for p in relay_el.findall("Parameter")
        }
        self.assertEqual(params["incident_id"], inc_id)
        self.assertEqual(params["op_token"], trigger["op_token"])

        # WebSocket handshake without valid X-Twilio-Signature must fail 403
        with self.assertRaises(WebSocketHandshakeError) as ctx:
            RelayWebSocketClient(
                "127.0.0.1",
                self.port,
                path="/voice/relay",
                extra_headers={"X-Twilio-Signature": "FORGED_WS_SIG=="},
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(len(self.executor.calls), 0)

        ws_url = self.app.build_relay_ws_url()
        ws_sig = compute_twilio_signature(self.auth_token, ws_url, {})

        # Forged op_token inside setup.customParameters must fail safely and close
        with RelayWebSocketClient(
            "127.0.0.1",
            self.port,
            path="/voice/relay",
            extra_headers={"X-Twilio-Signature": ws_sig},
        ) as ws_forged:
            ws_forged.send_json(
                {
                    "type": "setup",
                    "sessionId": "VX_FORGED",
                    "callSid": call_sid,
                    "customParameters": {
                        "incident_id": inc_id,
                        "op_token": params["op_token"][:-4] + "0000",
                    },
                }
            )
            frames = ws_forged.recv_until_end_or_idle()
            self.assertEqual([f["type"] for f in frames], ["text", "end"])
            self.assertIn("Rejected invalid", frames[0]["token"])
        self.assertEqual(len(self.executor.calls), 0)

        # Full live sequence: setup -> interrupt -> dtmf('9') -> prompt(negation) -> prompt(approve)
        with RelayWebSocketClient(
            "127.0.0.1",
            self.port,
            path="/voice/relay",
            extra_headers={"X-Twilio-Signature": ws_sig},
        ) as ws:
            ws.send_json(
                {
                    "type": "setup",
                    "sessionId": "VX_LIVE_001",
                    "callSid": call_sid,
                    "customParameters": params,
                }
            )
            ws.send_json(
                {"type": "interrupt", "utteranceUntilInterrupt": "P0 alert on sub2api"}
            )
            ws.send_json({"type": "dtmf", "digit": "9"})
            replay_frames = ws.recv_until_end_or_idle()
            self.assertEqual([f["type"] for f in replay_frames], ["text"])
            self.assertTrue(replay_frames[0]["last"])
            self.assertIn("http_5xx_rate=44.1%", replay_frames[0]["token"])

            # Negation guard over ConversationRelay prompt
            ws.send_json(
                {
                    "type": "prompt",
                    "voicePrompt": "do not approve yet",
                    "last": True,
                }
            )
            neg_frames = ws.recv_until_end_or_idle()
            self.assertEqual([f["type"] for f in neg_frames], ["text"])
            self.assertIn("No changes executed", neg_frames[0]["token"])
            self.assertEqual(len(self.executor.calls), 0)

            # Final approval over streamed prompt chunks -> text + end
            ws.send_json(
                {"type": "prompt", "voicePrompt": "please approve", "last": False}
            )
            ws.send_json(
                {"type": "prompt", "voicePrompt": "failover now", "last": True}
            )
            done_frames = ws.recv_until_end_or_idle()
            self.assertEqual([f["type"] for f in done_frames], ["text", "end"])
            self.assertTrue(done_frames[0]["last"])
            self.assertIn("shift_gateway_traffic", done_frames[0]["token"])

        self.assertEqual(self.executor.calls, [("shift_gateway_traffic", inc_id)])

        # Replay the exact final op_token in a duplicate WebSocket session -> deduplicated_noop
        latest_op_token = self.app.store.get_incident(inc_id, include_secrets=True)
        from agent_core import issue_op_token

        consumed_token = issue_op_token(
            self.app.token_secret,
            inc_id,
            latest_op_token["op_token_nonce"],
            latest_op_token["op_token_expires_at"],
        )
        with RelayWebSocketClient(
            "127.0.0.1",
            self.port,
            path="/voice/relay",
            extra_headers={"X-Twilio-Signature": ws_sig},
        ) as ws_dup:
            ws_dup.send_json(
                {
                    "type": "setup",
                    "sessionId": "VX_REPLAY_DUP",
                    "callSid": call_sid,
                    "customParameters": {
                        "incident_id": inc_id,
                        "op_token": consumed_token,
                    },
                }
            )
            dup_frames = ws_dup.recv_until_end_or_idle()
            self.assertEqual([f["type"] for f in dup_frames], ["text", "end"])
            self.assertIn("already processed", dup_frames[0]["token"])

        self.assertEqual(len(self.executor.calls), 1)
        _, state = self._get_json("/incidents")
        self.assertEqual(state["counts"]["runbook_executions"], 1)
        relay_logs = [
            row for row in state["audit_logs"] if row["endpoint"] == "/voice/relay"
        ]
        relay_outcomes = [row["outcome"] for row in relay_logs]
        self.assertIn("rejected_signature", relay_outcomes)
        self.assertIn("rejected_op_token", relay_outcomes)
        self.assertIn("session_bound", relay_outcomes)
        self.assertIn("interrupted", relay_outcomes)
        self.assertIn("replayed_metrics", relay_outcomes)
        self.assertIn("unrecognized_reprompt", relay_outcomes)
        self.assertIn("remediated", relay_outcomes)
        self.assertIn("deduplicated_noop", relay_outcomes)


if __name__ == "__main__":
    unittest.main()
