#!/usr/bin/env python3
"""Automated unit and end-to-end tests for Voice AI On-Call Incident Responder."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import http.client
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
    DEFAULT_SECRETS_FILE,
    BriefingGenerator,
    TwilioCallAdapter,
    TwilioRestClient,
    analyze_mulaw_frame,
    auto_load_env,
    compute_twilio_signature,
    issue_op_token,
    parse_env_file,
    parse_voice_or_dtmf_intent,
    synthesize_mulaw_tone,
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
        try:
            with urllib.request.urlopen(f"{self.base_url}{path}", timeout=5.0) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            try:
                return err.code, json.loads(err.read().decode("utf-8"))
            finally:
                err.close()

    def _get_text(self, path: str) -> tuple[int, str, str]:
        try:
            with urllib.request.urlopen(f"{self.base_url}{path}", timeout=5.0) as resp:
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

    def test_08_real_token_signature_and_live_check_twilio(self) -> None:
        if not DEFAULT_SECRETS_FILE.is_file():
            self.skipTest("Local secrets file not present.")

        secrets_map = parse_env_file(DEFAULT_SECRETS_FILE)
        live_sid = secrets_map.get("TWILIO_ACCOUNT_SID", "").strip()
        live_token = secrets_map.get("TWILIO_AUTH_TOKEN", "").strip()
        live_to = secrets_map.get("ONCALL_TEST_TO_NUMBER", "").strip()
        self.assertTrue(live_sid and live_token)

        # Verify Twilio signature generation & enforcement using the real Auth Token
        live_app = VoiceOncallApp(
            db_path=self.db_path,
            public_base_url="https://demo-check.trycloudflare.com",
            twilio_account_sid=live_sid,
            twilio_auth_token=live_token,
            twilio_dry_run=True,
        )
        stream_ws = live_app.build_stream_ws_url()
        valid_ws_sig = compute_twilio_signature(live_token, stream_ws, {})
        ok, status = live_app._verify_twilio_request(
            "/voice/stream",
            {"X-Twilio-Signature": valid_ws_sig},
            {},
        )
        self.assertTrue(ok)
        self.assertEqual(status, "verified_hmac_sha1")

        bad_ok, bad_status = live_app._verify_twilio_request(
            "/voice/stream",
            {"X-Twilio-Signature": "TAMPERED=="},
            {},
        )
        self.assertFalse(bad_ok)
        self.assertEqual(bad_status, "invalid_signature")

        # Run read-only --check-twilio CLI against live Twilio REST API (strictly GET only)
        proc = subprocess.run(
            [
                sys.executable,
                "-W",
                "error::ResourceWarning",
                str(PROTO_DIR / "server.py"),
                "--check-twilio",
            ],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
        self.assertIn("Account HTTP Status : 200", proc.stdout)
        self.assertIn("active", proc.stdout)
        self.assertIn("Trial", proc.stdout)
        self.assertNotIn(live_token, proc.stdout)
        self.assertNotIn(live_sid, proc.stdout)
        if live_to:
            self.assertNotIn(live_to, proc.stdout)
            self.assertNotIn(live_to, proc.stderr)

    def test_09_media_streams_websocket_end_to_end(self) -> None:
        import base64

        status, trigger = self._post_json(
            "/alert/trigger",
            {
                "service": "sub2api-gateway-stream",
                "severity": "P0",
                "alert_type": "sub2api_upstream_5xx",
                "metrics": {"http_5xx_rate": "41.2%", "tp99_ms": 4950},
            },
        )
        self.assertEqual(status, 201)
        inc_id = trigger["incident"]["id"]
        call_sid = trigger["call"]["call_sid"]

        # Fetch <Connect><Stream> TwiML via ?mode=stream
        t_status, _, stream_xml = self._post_twilio(
            trigger["stream_twiml_url"],
            {"CallSid": call_sid, "CallStatus": "in-progress"},
        )
        self.assertEqual(t_status, 200)
        root = ET.fromstring(stream_xml)
        self.assertIsNotNone(root.find("./Say"))
        stream_el = root.find("./Connect/Stream")
        self.assertIsNotNone(stream_el)
        self.assertTrue(stream_el.attrib["url"].endswith("/voice/stream"))
        params = {
            p.attrib["name"]: p.attrib["value"] for p in stream_el.findall("Parameter")
        }
        self.assertEqual(params["incident_id"], inc_id)
        self.assertEqual(params["op_token"], trigger["op_token"])

        # Bad signature on /voice/stream WebSocket must fail 403
        with self.assertRaises(WebSocketHandshakeError) as ctx:
            RelayWebSocketClient(
                "127.0.0.1",
                self.port,
                path="/voice/stream",
                extra_headers={"X-Twilio-Signature": "FORGED_STREAM_SIG=="},
            )
        self.assertEqual(ctx.exception.status_code, 403)

        stream_ws_url = self.app.build_stream_ws_url()
        stream_sig = compute_twilio_signature(self.auth_token, stream_ws_url, {})

        silence_b64 = base64.b64encode(b"\xff" * 160).decode("ascii")
        speech_b64 = base64.b64encode(
            synthesize_mulaw_tone(440.0, duration_ms=40, amplitude=10000)
        ).decode("ascii")

        with RelayWebSocketClient(
            "127.0.0.1",
            self.port,
            path="/voice/stream",
            extra_headers={"X-Twilio-Signature": stream_sig},
        ) as ws:
            ws.send_json({"event": "connected", "protocol": "Call", "version": "1.0.0"})
            ws.send_json(
                {
                    "event": "start",
                    "sequenceNumber": "1",
                    "start": {
                        "streamSid": "MZ_STREAM_01",
                        "callSid": call_sid,
                        "customParameters": params,
                    },
                }
            )
            ready_frames = ws.recv_until_mark("stream_ready")
            self.assertTrue(any(f.get("event") == "media" for f in ready_frames))
            self.assertEqual(ready_frames[-1]["mark"]["name"], "stream_ready")

            # Send silence followed by active 440Hz mu-law voice energy
            ws.send_json(
                {
                    "event": "media",
                    "streamSid": "MZ_STREAM_01",
                    "media": {"payload": silence_b64},
                }
            )
            ws.send_json(
                {
                    "event": "media",
                    "streamSid": "MZ_STREAM_01",
                    "media": {"payload": speech_b64},
                }
            )

            # DTMF 1 -> executes idempotent self-healing + streams outbound chime + mark
            ws.send_json(
                {
                    "event": "dtmf",
                    "streamSid": "MZ_STREAM_01",
                    "dtmf": {"digit": "1"},
                }
            )
            rem_frames = ws.recv_until_mark(f"remediated:{inc_id}")
            out_media = [f for f in rem_frames if f.get("event") == "media"]
            self.assertGreaterEqual(len(out_media), 1)
            self.assertGreater(
                analyze_mulaw_frame(out_media[0]["media"]["payload"])["rms"], 500.0
            )
            self.assertEqual(rem_frames[-1]["mark"]["name"], f"remediated:{inc_id}")

            # Duplicate DTMF 1 -> deduplicated_noop
            ws.send_json(
                {
                    "event": "dtmf",
                    "streamSid": "MZ_STREAM_01",
                    "dtmf": {"digit": "1"},
                }
            )
            dup_frames = ws.recv_until_mark(f"deduplicated_noop:{inc_id}")
            self.assertEqual(
                dup_frames[-1]["mark"]["name"], f"deduplicated_noop:{inc_id}"
            )

            ws.send_json(
                {
                    "event": "stop",
                    "streamSid": "MZ_STREAM_01",
                    "stop": {"callSid": call_sid},
                }
            )

        self.assertEqual(self.executor.calls, [("shift_gateway_traffic", inc_id)])

        # Inbound /voice/incoming?mode=stream creates/binds open incident & supports DTMF 2 escalate
        bad_in_status, _, _ = self._post_twilio(
            f"{self.base_url}/voice/incoming?mode=stream",
            {"CallSid": "CA_IN_01"},
            override_sig="BAD_SIG==",
        )
        self.assertEqual(bad_in_status, 403)

        in_status, _, in_xml = self._post_twilio(
            f"{self.base_url}/voice/incoming?mode=stream",
            {"CallSid": "CA_IN_02"},
        )
        self.assertEqual(in_status, 200)
        in_stream = ET.fromstring(in_xml).find("./Connect/Stream")
        self.assertIsNotNone(in_stream)
        in_params = {
            p.attrib["name"]: p.attrib["value"] for p in in_stream.findall("Parameter")
        }
        inc2_id = in_params["incident_id"]

        with RelayWebSocketClient(
            "127.0.0.1",
            self.port,
            path="/voice/stream",
            extra_headers={"X-Twilio-Signature": stream_sig},
        ) as ws2:
            ws2.send_json(
                {
                    "event": "start",
                    "start": {
                        "streamSid": "MZ_STREAM_02",
                        "callSid": "CA_IN_02",
                        "customParameters": in_params,
                    },
                }
            )
            ws2.recv_until_mark("stream_ready")
            ws2.send_json(
                {
                    "event": "dtmf",
                    "streamSid": "MZ_STREAM_02",
                    "dtmf": {"digit": "2"},
                }
            )
            esc_frames = ws2.recv_until_mark(f"escalated:{inc2_id}")
            self.assertEqual(esc_frames[-1]["mark"]["name"], f"escalated:{inc2_id}")
            ws2.send_json(
                {
                    "event": "mark",
                    "streamSid": "MZ_STREAM_02",
                    "mark": {"name": f"escalated:{inc2_id}"},
                }
            )

        self.assertEqual(len(self.executor.calls), 1)
        _, state = self._get_json("/api/incidents")
        stream_outcomes = [
            row["outcome"]
            for row in state["audit_logs"]
            if row["endpoint"] == "/voice/stream"
        ]
        for expected in (
            "rejected_signature",
            "stream_started",
            "vad_active",
            "remediated",
            "deduplicated_noop",
            "stream_stopped",
            "escalated",
        ):
            self.assertIn(expected, stream_outcomes)

    def test_10_judge_console_and_trigger_call_guards(self) -> None:
        status, ctype, html = self._get_text("/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", ctype)
        self.assertIn("Voice AI On-Call Incident Responder", html)
        self.assertIn("/api/trigger-call", html)

        api_status, api_data = self._get_json("/api/incidents")
        self.assertEqual(api_status, 200)
        self.assertIn("dial_in_number", api_data)
        self.assertIn("stream_ws_url", api_data)
        self.assertFalse(api_data["passcode_configured"])

        # Unconfigured DEMO_PASSCODE -> 403
        st_no_pass, err_no_pass = self._post_json("/api/trigger-call", {"passcode": "x"})
        self.assertEqual(st_no_pass, 403)
        self.assertEqual(err_no_pass["error"], "demo_passcode_not_configured")

        # Invalid passcode -> 403
        self.app.demo_passcode = "judge-secret-2026"
        st_bad_pass, err_bad_pass = self._post_json(
            "/api/trigger-call", {"passcode": "wrong"}
        )
        self.assertEqual(st_bad_pass, 403)
        self.assertEqual(err_bad_pass["error"], "invalid_passcode")

        # Valid passcode with missing from_number / to_number -> 400 missing_twilio_config
        st_missing, err_missing = self._post_json(
            "/api/trigger-call", {"passcode": "judge-secret-2026"}
        )
        self.assertEqual(st_missing, 400)
        self.assertEqual(err_missing["error"], "missing_twilio_config")
        self.assertIn("TWILIO_FROM_NUMBER", err_missing["missing"])

        captured: dict = {}

        class MockTwilioCallsAPI(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                captured["path"] = self.path
                captured["body"] = urllib.parse.parse_qs(
                    self.rfile.read(length).decode("utf-8")
                )
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps({"sid": "CA_JUDGE_01", "status": "queued"}).encode("utf-8")
                )

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        mock_srv = HTTPServer(("127.0.0.1", 0), MockTwilioCallsAPI)
        mock_thread = threading.Thread(target=mock_srv.serve_forever, daemon=True)
        mock_thread.start()
        live_db = Path(self.tmp_dir.name) / "judge.db"
        live_app = VoiceOncallApp(
            db_path=live_db,
            public_base_url="https://judge-demo.trycloudflare.com",
            twilio_account_sid="AC_MOCK_123",
            twilio_auth_token="mock_auth_secret",
            twilio_from_number="+15550107777",
            twilio_api_base_url=f"http://127.0.0.1:{mock_srv.server_address[1]}",
            twilio_dry_run=False,
            demo_passcode="judge-pass-2026",
            default_voice_mode="stream",
            call_cooldown_seconds=30.0,
        )
        live_httpd = create_http_server(live_app, host="127.0.0.1", port=0)
        live_thread = threading.Thread(target=live_httpd.serve_forever, daemon=True)
        live_thread.start()
        live_base = f"http://127.0.0.1:{live_httpd.server_address[1]}"
        try:
            req = urllib.request.Request(
                f"{live_base}/api/trigger-call",
                data=json.dumps(
                    {
                        "passcode": "judge-pass-2026",
                        "scenario": "k8s_node_oom_dstate",
                        "mode": "stream",
                        "to_number": "+15550109876",
                    }
                ).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                self.assertEqual(resp.status, 201)
                res_body = json.loads(resp.read().decode("utf-8"))

            self.assertEqual(res_body["call"]["call_sid"], "CA_JUDGE_01")
            self.assertEqual(res_body["call"]["to_masked"], "+***-***-9876")
            self.assertEqual(
                captured["path"], "/2010-04-01/Accounts/AC_MOCK_123/Calls.json"
            )
            self.assertEqual(captured["body"]["To"], ["+15550109876"])
            self.assertEqual(captured["body"]["From"], ["+15550107777"])
            self.assertIn("mode=stream", captured["body"]["Url"][0])

            # Ensure raw to_number never leaks into /api/incidents
            with urllib.request.urlopen(
                f"{live_base}/api/incidents", timeout=5.0
            ) as state_resp:
                raw_state_text = state_resp.read().decode("utf-8")
            self.assertNotIn("+15550109876", raw_state_text)
            self.assertIn("+***-***-9876", raw_state_text)

            # Immediate retry must be blocked by 429 cooldown guard
            req2 = urllib.request.Request(
                f"{live_base}/api/trigger-call",
                data=json.dumps(
                    {
                        "passcode": "judge-pass-2026",
                        "to_number": "+15550109876",
                    }
                ).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            try:
                with urllib.request.urlopen(req2, timeout=5.0):
                    self.fail("Expected HTTP 429 rate limit")
            except urllib.error.HTTPError as err:
                try:
                    self.assertEqual(err.code, 429)
                    err_json = json.loads(err.read().decode("utf-8"))
                    self.assertEqual(err_json["error"], "rate_limited")
                    self.assertGreater(err_json["retry_after_seconds"], 0)
                finally:
                    err.close()
        finally:
            live_httpd.shutdown()
            live_httpd.server_close()
            mock_srv.shutdown()
            mock_srv.server_close()

    def test_11_cli_provision_and_configure_webhook_mocked(self) -> None:
        state = {"mode": "21404", "owned": False, "voice_url": "", "voice_method": ""}

        class MockTwilioAdminAPI(BaseHTTPRequestHandler):
            def _send(self, code: int, payload: dict) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                if "/IncomingPhoneNumbers.json" in self.path:
                    nums = (
                        [
                            {
                                "sid": "PN_MOCK_01",
                                "phone_number": "+15550104444",
                                "voice_url": state["voice_url"],
                                "voice_method": state["voice_method"],
                            }
                        ]
                        if state["owned"]
                        else []
                    )
                    self._send(200, {"incoming_phone_numbers": nums})
                    return
                if "/AvailablePhoneNumbers/US/Local.json" in self.path:
                    self._send(
                        200,
                        {
                            "available_phone_numbers": [
                                {
                                    "phone_number": "+15550104444",
                                    "capabilities": {"voice": True, "SMS": True},
                                }
                            ]
                        },
                    )
                    return
                self._send(404, {"message": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                form = {
                    k: v
                    for k, v in urllib.parse.parse_qsl(
                        self.rfile.read(length).decode("utf-8"),
                        keep_blank_values=True,
                    )
                }
                if self.path.endswith("/IncomingPhoneNumbers.json"):
                    if state["mode"] == "21404":
                        self._send(
                            400,
                            {
                                "code": 21404,
                                "message": "Trial account requires verified caller ID",
                            },
                        )
                        return
                    state["owned"] = True
                    self._send(
                        201,
                        {
                            "sid": "PN_MOCK_01",
                            "phone_number": form.get("PhoneNumber", "+15550104444"),
                        },
                    )
                    return
                if self.path.endswith("/IncomingPhoneNumbers/PN_MOCK_01.json"):
                    state["voice_url"] = form.get("VoiceUrl", "")
                    state["voice_method"] = form.get("VoiceMethod", "")
                    self._send(
                        200,
                        {
                            "sid": "PN_MOCK_01",
                            "voice_url": state["voice_url"],
                            "voice_method": state["voice_method"],
                        },
                    )
                    return
                self._send(404, {"message": "not_found"})

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        srv = HTTPServer(("127.0.0.1", 0), MockTwilioAdminAPI)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        env_file = Path(self.tmp_dir.name) / "twilio_env.txt"
        env_file.write_text(
            "TWILIO_ACCOUNT_SID=AC_MOCK_123\n"
            "TWILIO_AUTH_TOKEN=tok_keep\n"
            "TWILIO_FROM_NUMBER=\n",
            encoding="utf-8",
        )
        env_file.chmod(0o600)
        try:
            client = TwilioRestClient(
                account_sid="AC_MOCK_123",
                auth_token="tok_keep",
                api_base_url=f"http://127.0.0.1:{srv.server_address[1]}",
            )
            blocked = client.provision_number(secrets_path=env_file)
            self.assertFalse(blocked["ok"])
            self.assertEqual(blocked["twilio_code"], 21404)
            self.assertIn("21404", blocked["hint"])

            state["mode"] = "ok"
            ok_res = client.provision_number(secrets_path=env_file)
            self.assertTrue(ok_res["ok"])
            self.assertEqual(ok_res["action"], "provisioned_new")
            self.assertEqual(ok_res["phone_number"], "+15550104444")
            self.assertEqual(env_file.stat().st_mode & 0o777, 0o600)
            parsed = parse_env_file(env_file)
            self.assertEqual(parsed["TWILIO_AUTH_TOKEN"], "tok_keep")
            self.assertEqual(parsed["TWILIO_FROM_NUMBER"], "+15550104444")

            wh_res = client.configure_webhook(
                from_number="+15550104444",
                https_base_url="https://demo-tunnel.trycloudflare.com",
            )
            self.assertTrue(wh_res["ok"])
            self.assertEqual(
                wh_res["voice_url"],
                "https://demo-tunnel.trycloudflare.com/voice/incoming",
            )
            self.assertEqual(wh_res["voice_method"], "POST")
            self.assertEqual(
                state["voice_url"],
                "https://demo-tunnel.trycloudflare.com/voice/incoming",
            )
        finally:
            srv.shutdown()
            srv.server_close()

    def test_12_reverse_proxy_one_console_and_browser_dialer(self) -> None:
        import base64

        # 1. auto_load_env loads missing or blank PUBLIC_BASE_URL & TWILIO_FROM_NUMBER
        env_dir = Path(self.tmp_dir.name) / "env_load"
        env_dir.mkdir(parents=True, exist_ok=True)
        sec_file = env_dir / "twilio_env.txt"
        sec_file.write_text(
            "TWILIO_FROM_NUMBER=+17372508034\n"
            "PUBLIC_BASE_URL=https://proxy-cfg.trycloudflare.com\n",
            encoding="utf-8",
        )
        fake_env = {"PUBLIC_BASE_URL": "   ", "EXISTING": "keep"}
        loaded = auto_load_env(
            secrets_path=sec_file, local_env_path=env_dir / "missing.env", environ=fake_env
        )
        self.assertEqual(fake_env["TWILIO_FROM_NUMBER"], "+17372508034")
        self.assertEqual(
            fake_env["PUBLIC_BASE_URL"], "https://proxy-cfg.trycloudflare.com"
        )
        self.assertEqual(fake_env["EXISTING"], "keep")
        self.assertIn("TWILIO_FROM_NUMBER", loaded)
        self.assertIn("PUBLIC_BASE_URL", loaded)

        # 2. Reverse-proxy Host + X-Forwarded-Proto: https -> X-Twilio-Signature + wss://
        proxy_url = "https://proxy-test.trycloudflare.com/voice/incoming?mode=stream"
        proxy_params = {"CallSid": "CA_PROXY_01", "CallStatus": "ringing"}
        proxy_sig = compute_twilio_signature(self.auth_token, proxy_url, proxy_params)
        encoded_body = urllib.parse.urlencode(proxy_params).encode("utf-8")

        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5.0)
        try:
            conn.putrequest(
                "POST",
                "/voice/incoming?mode=stream",
                skip_host=True,
                skip_accept_encoding=True,
            )
            conn.putheader("Host", "proxy-test.trycloudflare.com")
            conn.putheader("X-Forwarded-Proto", "https")
            conn.putheader("Content-Type", "application/x-www-form-urlencoded")
            conn.putheader("Content-Length", str(len(encoded_body)))
            conn.putheader("X-Twilio-Signature", proxy_sig)
            conn.endheaders(encoded_body)
            resp = conn.getresponse()
            xml_body = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200, msg=xml_body)
        finally:
            conn.close()

        stream_el = ET.fromstring(xml_body).find("./Connect/Stream")
        self.assertIsNotNone(stream_el)
        self.assertEqual(
            stream_el.attrib["url"], "wss://proxy-test.trycloudflare.com/voice/stream"
        )

        # 3. PUBLIC_BASE_URL overrides local Host header (e.g. cloudflared forwarding Host: 127.0.0.1)
        cfg_db = Path(self.tmp_dir.name) / "proxy_cfg.db"
        cfg_app = VoiceOncallApp(
            db_path=cfg_db,
            public_base_url="https://proxy-cfg.trycloudflare.com",
            twilio_account_sid="AC_MOCK_123",
            twilio_auth_token=self.auth_token,
            twilio_from_number="+17372508034",
            twilio_dry_run=True,
            default_voice_mode="stream",
            runbook_executor=self.executor,
        )
        cfg_httpd = create_http_server(cfg_app, host="127.0.0.1", port=0)
        cfg_thread = threading.Thread(target=cfg_httpd.serve_forever, daemon=True)
        cfg_thread.start()
        try:
            cfg_url = "https://proxy-cfg.trycloudflare.com/voice/incoming"
            cfg_params = {"CallSid": "CA_PROXY_02"}
            cfg_sig = compute_twilio_signature(self.auth_token, cfg_url, cfg_params)
            cfg_body = urllib.parse.urlencode(cfg_params).encode("utf-8")
            conn2 = http.client.HTTPConnection(
                "127.0.0.1", cfg_httpd.server_address[1], timeout=5.0
            )
            try:
                conn2.request(
                    "POST",
                    "/voice/incoming",
                    body=cfg_body,
                    headers={
                        "Content-Type": "application/x-www-form-urlencoded",
                        "X-Twilio-Signature": cfg_sig,
                    },
                )
                r2 = conn2.getresponse()
                r2_xml = r2.read().decode("utf-8")
                self.assertEqual(r2.status, 200, msg=r2_xml)
            finally:
                conn2.close()
            cfg_stream = ET.fromstring(r2_xml).find("./Connect/Stream")
            self.assertEqual(
                cfg_stream.attrib["url"],
                "wss://proxy-cfg.trycloudflare.com/voice/stream",
            )
        finally:
            cfg_httpd.shutdown()
            cfg_httpd.server_close()

        # 4. Browser Media Streams Dialer HTML & authenticated WebSocket flow
        _, _, html = self._get_text("/")
        self.assertIn("Browser Media Streams Dialer", html)
        self.assertIn("btn-ws-start", html)

        _, trig = self._post_json(
            "/alert/trigger",
            {
                "service": "sub2api-browser-ws",
                "severity": "P0",
                "alert_type": "sub2api_upstream_5xx",
                "metrics": {"http_5xx_rate": "43.0%"},
            },
        )
        b_inc_id = trig["incident"]["id"]
        b_token = trig["op_token"]
        b_call_sid = trig["call"]["call_sid"]

        with self.assertRaises(WebSocketHandshakeError) as bad_ws:
            RelayWebSocketClient(
                "127.0.0.1",
                self.port,
                path=f"/voice/stream?client=browser&incident_id={b_inc_id}&op_token=forged.1.deadbeef",
            )
        self.assertEqual(bad_ws.exception.status_code, 403)

        # Verify case-insensitive WebSocket upgrade headers (e.g. cloudflared Go canonical Sec-Websocket-Key)
        import socket as _socket

        with _socket.create_connection(("127.0.0.1", self.port), timeout=5.0) as raw_s:
            raw_s.sendall(
                (
                    f"GET /voice/stream?client=browser&incident_id={b_inc_id}&op_token={urllib.parse.quote(b_token)} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{self.port}\r\n"
                    "Upgrade: WebSocket\r\n"
                    "Connection: keep-alive, Upgrade\r\n"
                    "Sec-Websocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    "Sec-Websocket-Version: 13\r\n\r\n"
                ).encode("ascii")
            )
            upgrade_head = raw_s.recv(1024).decode("ascii", errors="replace")
            self.assertIn("101 Switching Protocols", upgrade_head)

        tone_b64 = base64.b64encode(
            synthesize_mulaw_tone(440.0, duration_ms=40, amplitude=9500)
        ).decode("ascii")
        with RelayWebSocketClient(
            "127.0.0.1",
            self.port,
            path=f"/voice/stream?client=browser&incident_id={b_inc_id}&op_token={urllib.parse.quote(b_token)}",
        ) as bws:
            bws.send_json({"event": "connected", "protocol": "Call", "version": "1.0.0"})
            bws.send_json(
                {
                    "event": "start",
                    "start": {
                        "streamSid": "MZ_BROWSER_01",
                        "callSid": b_call_sid,
                        "customParameters": {
                            "incident_id": b_inc_id,
                            "op_token": b_token,
                        },
                    },
                }
            )
            bws.recv_until_mark("stream_ready")
            bws.send_json(
                {
                    "event": "media",
                    "streamSid": "MZ_BROWSER_01",
                    "media": {"payload": tone_b64},
                }
            )
            bws.send_json(
                {
                    "event": "dtmf",
                    "streamSid": "MZ_BROWSER_01",
                    "dtmf": {"digit": "1"},
                }
            )
            done_frames = bws.recv_until_mark(f"remediated:{b_inc_id}")
            self.assertTrue(any(f.get("event") == "media" for f in done_frames))
            bws.send_json(
                {
                    "event": "mark",
                    "streamSid": "MZ_BROWSER_01",
                    "mark": {"name": f"remediated:{b_inc_id}"},
                }
            )
        self.assertIn(("shift_gateway_traffic", b_inc_id), self.executor.calls)

        # 5. One Console Trial Sandbox readiness, graceful --configure-webhook, and 21215 hint
        class MockOneConsoleAPI(BaseHTTPRequestHandler):
            def _send(self, code: int, payload: dict) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if self.path.endswith("/Balance.json"):
                    self._send(200, {"balance": "0.0", "currency": "USD"})
                elif "/IncomingPhoneNumbers.json" in self.path:
                    self._send(200, {"incoming_phone_numbers": []})
                elif "/OutgoingCallerIds.json" in self.path:
                    self._send(200, {"outgoing_caller_ids": []})
                elif "/AvailablePhoneNumbers/US/Local.json" in self.path:
                    self._send(
                        200,
                        {
                            "available_phone_numbers": [
                                {"phone_number": "+15550105555", "capabilities": {"voice": True}}
                            ]
                        },
                    )
                elif self.path.endswith(".json"):
                    self._send(200, {"status": "active", "type": "Trial"})
                else:
                    self._send(404, {"message": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                if length > 0:
                    self.rfile.read(length)
                self._send(
                    400,
                    {
                        "code": 21215,
                        "message": "Account not authorized to call international destination.",
                    },
                )

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        oc_srv = HTTPServer(("127.0.0.1", 0), MockOneConsoleAPI)
        oc_thread = threading.Thread(target=oc_srv.serve_forever, daemon=True)
        oc_thread.start()
        oc_db = Path(self.tmp_dir.name) / "one_console.db"
        oc_app = VoiceOncallApp(
            db_path=oc_db,
            public_base_url="https://proxy-cfg.trycloudflare.com",
            twilio_account_sid="AC_MOCK_123",
            twilio_auth_token="mock_tok",
            twilio_from_number="+17372508034",
            twilio_api_base_url=f"http://127.0.0.1:{oc_srv.server_address[1]}",
            twilio_dry_run=False,
            demo_passcode="judge-pass-2026",
            default_voice_mode="stream",
        )
        oc_httpd = create_http_server(oc_app, host="127.0.0.1", port=0)
        oc_httpd_thread = threading.Thread(target=oc_httpd.serve_forever, daemon=True)
        oc_httpd_thread.start()
        try:
            rest_client = TwilioRestClient(
                account_sid="AC_MOCK_123",
                auth_token="mock_tok",
                api_base_url=f"http://127.0.0.1:{oc_srv.server_address[1]}",
            )
            rep = rest_client.check_readiness(
                configured_from_number="+17372508034",
                has_test_to_number=True,
                public_base_url="https://proxy-cfg.trycloudflare.com",
            )
            self.assertTrue(rep["one_console_sandbox_mode"])
            self.assertTrue(rep["one_console_inbound_ready"])
            report_text = rest_client.format_readiness_report(rep)
            self.assertIn("One Console Trial Sandbox (Inbound Ready)", report_text)

            wh = rest_client.configure_webhook(
                from_number="+17372508034",
                https_base_url="https://proxy-cfg.trycloudflare.com",
            )
            self.assertTrue(wh["ok"])
            self.assertEqual(wh["mode"], "one_console_trial_sandbox")
            self.assertEqual(
                wh["voice_url"], "https://proxy-cfg.trycloudflare.com/voice/incoming"
            )

            call_req = urllib.request.Request(
                f"http://127.0.0.1:{oc_httpd.server_address[1]}/api/trigger-call",
                data=json.dumps(
                    {
                        "passcode": "judge-pass-2026",
                        "to_number": "+15550109999",
                    }
                ).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            try:
                with urllib.request.urlopen(call_req, timeout=5.0):
                    self.fail("Expected HTTP 502 for Twilio 21215 error")
            except urllib.error.HTTPError as err:
                try:
                    self.assertEqual(err.code, 502)
                    err_body = json.loads(err.read().decode("utf-8"))
                    self.assertEqual(
                        err_body["category"], "trial_international_voice_restricted"
                    )
                    self.assertEqual(err_body["twilio_code"], 21215)
                    self.assertIn("$25 Hackathon Promo Code", err_body["hint"])
                    self.assertIn("Browser Media Streams Dialer", err_body["hint"])
                finally:
                    err.close()
        finally:
            oc_httpd.shutdown()
            oc_httpd.server_close()
            oc_srv.shutdown()
            oc_srv.server_close()


if __name__ == "__main__":
    unittest.main()
