#!/usr/bin/env python3
"""HTTP Webhook, TwiML & Native Twilio ConversationRelay WebSocket Server.

Zero third-party dependencies: standard Python 3 library only.
Supports:
  - POST /alert/trigger
  - POST /voice/twiml        (default ConversationRelay XML, or ?mode=gather)
  - GET  /voice/relay        (RFC 6455 WebSocket for Twilio ConversationRelay)
  - POST /voice/action       (<Gather> callback fallback)
  - GET  /health
  - GET  /incidents
  - `python3 server.py --demo` (full end-to-end local simulation & audit replay)
"""

from __future__ import annotations

import argparse
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import sys
import tempfile
import threading
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agent_core import (  # noqa: E402
    DEFAULT_TWILIO_API_BASE_URL,
    DEFAULT_TWILIO_FROM_NUMBER,
    BriefingGenerator,
    IncidentStore,
    SafeRunbookExecutor,
    TwilioCallAdapter,
    compute_twilio_signature,
    verify_op_token,
    verify_twilio_signature,
)

VOICE_NAME = "Polly.Joanna"
SPEECH_HINTS = (
    "approve,approved,confirm,failover,escalate,replay,确认,切流,执行,升级,复播"
)
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_WS_PAYLOAD_BYTES = 1024 * 1024


def build_conversation_relay_twiml(
    ws_url: str,
    welcome_greeting: str,
    incident_id: str,
    op_token: str,
) -> str:
    """Build compliant Twilio <Response><Connect><ConversationRelay> XML."""
    response = ET.Element("Response")
    connect = ET.SubElement(response, "Connect")
    relay = ET.SubElement(
        connect,
        "ConversationRelay",
        {
            "url": ws_url,
            "welcomeGreeting": welcome_greeting,
            "dtmfDetection": "true",
            "voice": VOICE_NAME,
            "language": "en-US",
            "interruptible": "true",
            "hints": SPEECH_HINTS,
        },
    )
    ET.SubElement(relay, "Parameter", {"name": "incident_id", "value": incident_id})
    ET.SubElement(relay, "Parameter", {"name": "op_token", "value": op_token})
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(
        response, encoding="unicode"
    )


def build_gather_twiml(action_url: str, spoken_prompt: str) -> str:
    """Build compliant Twilio <Response><Gather input="dtmf speech">...</Response> XML."""
    response = ET.Element("Response")
    gather = ET.SubElement(
        response,
        "Gather",
        {
            "input": "dtmf speech",
            "action": action_url,
            "method": "POST",
            "numDigits": "1",
            "speechTimeout": "auto",
            "language": "en-US",
            "hints": SPEECH_HINTS,
        },
    )
    say_gather = ET.SubElement(gather, "Say", {"voice": VOICE_NAME})
    say_gather.text = spoken_prompt

    say_timeout = ET.SubElement(response, "Say", {"voice": VOICE_NAME})
    say_timeout.text = (
        "No confirmation received. Leaving incident unchanged. Goodbye."
    )
    ET.SubElement(response, "Hangup")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(
        response, encoding="unicode"
    )


def build_final_twiml(message: str) -> str:
    """Build terminal Twilio <Response><Say>...</Say><Hangup/></Response> XML."""
    response = ET.Element("Response")
    say = ET.SubElement(response, "Say", {"voice": VOICE_NAME})
    say.text = message
    ET.SubElement(response, "Hangup")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(
        response, encoding="unicode"
    )


def compute_ws_accept(sec_key: str) -> str:
    digest = hashlib.sha1(f"{sec_key.strip()}{WS_GUID}".encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _read_exact(stream: Any, length: int) -> bytes:
    buf = bytearray()
    while len(buf) < length:
        chunk = stream.read(length - len(buf))
        if not chunk:
            raise EOFError("Unexpected EOF while reading WebSocket frame.")
        buf.extend(chunk)
    return bytes(buf)


def ws_send_frame(
    stream: Any, opcode: int, payload: bytes = b"", mask: bool = False
) -> None:
    """Encode and write a single RFC 6455 WebSocket frame."""
    header = bytearray([0x80 | (opcode & 0x0F)])
    length = len(payload)
    mask_bit = 0x80 if mask else 0x00

    if length < 126:
        header.append(mask_bit | length)
    elif length < 65536:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", length))

    if mask:
        mask_key = os.urandom(4)
        header.extend(mask_key)
        body = bytes(b ^ mask_key[idx % 4] for idx, b in enumerate(payload))
    else:
        body = payload

    stream.write(bytes(header) + body)
    stream.flush()


def ws_send_json(stream: Any, payload: dict[str, Any], mask: bool = False) -> None:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    ws_send_frame(stream, opcode=0x1, payload=raw, mask=mask)


def ws_recv_message(
    rfile: Any,
    wfile_for_pong: Any = None,
    require_masked: bool = True,
) -> tuple[int, bytes]:
    """Read a complete RFC 6455 message (handling ping/pong and fragmentation)."""
    fragments: list[bytes] = []
    message_opcode: int | None = None

    while True:
        first_two = rfile.read(2)
        if not first_two:
            raise EOFError("WebSocket closed cleanly at frame boundary.")
        if len(first_two) < 2:
            first_two += _read_exact(rfile, 2 - len(first_two))

        b1, b2 = first_two[0], first_two[1]
        fin = bool(b1 & 0x80)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F

        if require_masked and not masked:
            raise ValueError("Client WebSocket frames must be masked per RFC 6455.")

        if length == 126:
            length = struct.unpack("!H", _read_exact(rfile, 2))[0]
        elif length == 127:
            length = struct.unpack("!Q", _read_exact(rfile, 8))[0]

        if length > MAX_WS_PAYLOAD_BYTES:
            raise ValueError(f"WebSocket payload too large: {length}")

        mask_key = _read_exact(rfile, 4) if masked else b""
        raw_payload = _read_exact(rfile, length) if length else b""
        if masked:
            payload = bytes(
                b ^ mask_key[idx % 4] for idx, b in enumerate(raw_payload)
            )
        else:
            payload = raw_payload

        # Control frames (Close=0x8, Ping=0x9, Pong=0xA)
        if opcode == 0x8:
            return 0x8, payload
        if opcode == 0x9:
            if wfile_for_pong is not None:
                ws_send_frame(
                    wfile_for_pong,
                    opcode=0xA,
                    payload=payload,
                    mask=not require_masked,
                )
            continue
        if opcode == 0xA:
            continue

        if opcode != 0x0:
            message_opcode = opcode
        elif message_opcode is None:
            raise ValueError("Received continuation frame without initial data frame.")

        fragments.append(payload)
        if fin:
            return message_opcode, b"".join(fragments)


class WebSocketHandshakeError(Exception):
    """Raised when an HTTP WebSocket upgrade is rejected (e.g. 403)."""

    def __init__(self, status_code: int, body: str) -> None:
        super().__init__(f"WebSocket upgrade failed ({status_code}): {body}")
        self.status_code = status_code
        self.body = body


class RelayWebSocketClient:
    """Minimal RFC 6455 test/demo client for local ConversationRelay verification."""

    def __init__(
        self,
        host: str,
        port: int,
        path: str = "/voice/relay",
        extra_headers: dict[str, str] | None = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self.sock = socket.create_connection((host, port), timeout=timeout_seconds)
        self.rfile = self.sock.makefile("rb")
        self.wfile = self.sock.makefile("wb")
        try:
            sec_key = base64.b64encode(os.urandom(16)).decode("ascii")
            headers = {
                "Host": f"{host}:{port}",
                "Upgrade": "websocket",
                "Connection": "Upgrade",
                "Sec-WebSocket-Key": sec_key,
                "Sec-WebSocket-Version": "13",
            }
            if extra_headers:
                headers.update(extra_headers)
            req_lines = [f"GET {path} HTTP/1.1"] + [
                f"{k}: {v}" for k, v in headers.items()
            ]
            raw_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii")
            self.wfile.write(raw_req)
            self.wfile.flush()

            status_line = self.rfile.readline().decode("ascii", errors="replace").strip()
            parts = status_line.split(" ", 2)
            status_code = int(parts[1]) if len(parts) >= 2 else 0
            resp_headers: dict[str, str] = {}
            while True:
                line = self.rfile.readline()
                if not line or line in (b"\r\n", b"\n"):
                    break
                if b":" in line:
                    k, v = line.decode("ascii", errors="replace").split(":", 1)
                    resp_headers[k.strip().lower()] = v.strip()

            if status_code != 101:
                clen = int(resp_headers.get("content-length") or "0")
                err_body = (
                    self.rfile.read(clen).decode("utf-8", errors="replace")
                    if clen > 0
                    else ""
                )
                raise WebSocketHandshakeError(status_code, err_body)

            expected_accept = compute_ws_accept(sec_key)
            if resp_headers.get("sec-websocket-accept") != expected_accept:
                raise WebSocketHandshakeError(500, "Invalid Sec-WebSocket-Accept header")
        except Exception:
            self.close()
            raise

    def __enter__(self) -> RelayWebSocketClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def send_json(self, payload: dict[str, Any]) -> None:
        ws_send_json(self.wfile, payload, mask=True)

    def _read_bytes(self, length: int) -> bytes:
        buf = bytearray()
        while len(buf) < length:
            chunk = self.sock.recv(length - len(buf))
            if not chunk:
                raise EOFError("WebSocket closed cleanly at frame boundary.")
            buf.extend(chunk)
        return bytes(buf)

    def recv_json(self) -> dict[str, Any] | None:
        fragments: list[bytes] = []
        message_opcode: int | None = None
        while True:
            try:
                first_two = self._read_bytes(2)
            except EOFError:
                return None
            b1, b2 = first_two[0], first_two[1]
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_bytes(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_bytes(8))[0]
            mask_key = self._read_bytes(4) if masked else b""
            raw_payload = self._read_bytes(length) if length else b""
            payload = (
                bytes(b ^ mask_key[idx % 4] for idx, b in enumerate(raw_payload))
                if masked
                else raw_payload
            )
            if opcode == 0x8:
                return None
            if opcode == 0x9:
                ws_send_frame(self.wfile, opcode=0xA, payload=payload, mask=True)
                continue
            if opcode == 0xA:
                continue
            if opcode != 0x0:
                message_opcode = opcode
            fragments.append(payload)
            if fin and message_opcode == 0x1:
                return json.loads(b"".join(fragments).decode("utf-8"))

    def recv_until_end_or_idle(
        self, expected_types: tuple[str, ...] = ("text", "end")
    ) -> list[dict[str, Any]]:
        """Read JSON frames until an 'end' frame, close frame, or single text reply."""
        frames: list[dict[str, Any]] = []
        while True:
            msg = self.recv_json()
            if msg is None:
                break
            frames.append(msg)
            msg_type = msg.get("type")
            if msg_type == "end":
                break
            # Non-terminal 'text' prompt replies arrive one frame per turn.
            if msg_type == "text" and "end" not in expected_types:
                break
            if msg_type == "text":
                # Peek briefly for trailing 'end' frame without blocking normal turns.
                self.sock.settimeout(0.08)
                try:
                    nxt = self.recv_json()
                    if nxt is not None:
                        frames.append(nxt)
                except (TimeoutError, socket.timeout, EOFError):
                    pass
                finally:
                    self.sock.settimeout(5.0)
                break
        return frames

    def close(self) -> None:
        for stream in (self.wfile, self.rfile):
            try:
                stream.close()
            except Exception:
                pass
        try:
            self.sock.close()
        except Exception:
            pass


class VoiceOncallApp:
    """Application container encapsulating state, security, HTTP & WebSocket handling."""

    def __init__(
        self,
        db_path: str | Path,
        public_base_url: str = "http://127.0.0.1:8088",
        twilio_account_sid: str = "",
        twilio_auth_token: str = "",
        twilio_from_number: str = DEFAULT_TWILIO_FROM_NUMBER,
        twilio_api_base_url: str = DEFAULT_TWILIO_API_BASE_URL,
        twilio_dry_run: bool = True,
        token_secret: str | None = None,
        openrouter_api_key: str = "",
        openrouter_model: str = "",
        openrouter_base_url: str = "",
        runbook_executor: SafeRunbookExecutor | None = None,
        default_voice_mode: str = "relay",
    ) -> None:
        self.public_base_url = public_base_url.rstrip("/")
        self.twilio_auth_token = twilio_auth_token.strip()
        self.token_secret = (
            token_secret or os.environ.get("ONCALL_TOKEN_SECRET") or secrets.token_hex(24)
        )
        self.default_voice_mode = (
            default_voice_mode.strip().lower()
            if default_voice_mode.strip().lower() in ("relay", "gather")
            else "relay"
        )
        self.store = IncidentStore(db_path=db_path, token_secret=self.token_secret)
        self.briefing = BriefingGenerator(
            openrouter_api_key=openrouter_api_key,
            openrouter_model=openrouter_model or None,
            openrouter_base_url=openrouter_base_url or None,
        )
        self.call_adapter = TwilioCallAdapter(
            account_sid=twilio_account_sid,
            auth_token=self.twilio_auth_token,
            from_number=twilio_from_number,
            api_base_url=twilio_api_base_url,
            dry_run=twilio_dry_run,
        )
        self.executor = runbook_executor or SafeRunbookExecutor()

    def build_action_url(self, incident_id: str, op_token: str) -> str:
        qs = urllib.parse.urlencode({"incident_id": incident_id, "op_token": op_token})
        return f"{self.public_base_url}/voice/action?{qs}"

    def build_twiml_url(
        self, incident_id: str, op_token: str, mode: str | None = None
    ) -> str:
        params = {"incident_id": incident_id, "op_token": op_token}
        if mode:
            params["mode"] = mode
        qs = urllib.parse.urlencode(params)
        return f"{self.public_base_url}/voice/twiml?{qs}"

    def build_relay_ws_url(self) -> str:
        parsed = urllib.parse.urlsplit(self.public_base_url)
        ws_scheme = "ws" if parsed.scheme == "http" and "127.0.0.1" in parsed.netloc else "wss"
        return f"{ws_scheme}://{parsed.netloc}/voice/relay"

    def build_spoken_brief(self, incident: dict[str, Any]) -> str:
        diag = incident["diagnosis"]
        return (
            f"{diag['voice_script']} "
            "Press 1 or say approve or failover to execute safe remediation. "
            "Press 2 or say escalate to escalate to the on-call lead. "
            "Press 9 or say replay to hear live metrics again."
        )

    def _verify_twilio_request(
        self,
        path_with_query: str,
        headers: dict[str, str],
        post_params: dict[str, str],
    ) -> tuple[bool, str]:
        if not self.twilio_auth_token:
            return True, "disabled_no_auth_token"

        sig = headers.get("X-Twilio-Signature", "") or headers.get(
            "x-twilio-signature", ""
        )
        parsed_pub = urllib.parse.urlsplit(self.public_base_url)
        candidates = [
            f"{self.public_base_url}{path_with_query}",
            f"wss://{parsed_pub.netloc}{path_with_query}",
            f"ws://{parsed_pub.netloc}{path_with_query}",
        ]
        host_header = headers.get("Host") or headers.get("host")
        if host_header:
            proto = (
                headers.get("X-Forwarded-Proto")
                or headers.get("x-forwarded-proto")
                or "http"
            )
            candidates.append(f"{proto}://{host_header}{path_with_query}")
            candidates.append(f"wss://{host_header}{path_with_query}")
            candidates.append(f"ws://{host_header}{path_with_query}")

        for url in candidates:
            if verify_twilio_signature(self.twilio_auth_token, url, post_params, sig):
                return True, "verified_hmac_sha1"
        return False, "invalid_signature"

    def handle_request(
        self,
        method: str,
        raw_path: str,
        headers: dict[str, str],
        raw_body: bytes,
    ) -> tuple[int, str, bytes]:
        parsed = urllib.parse.urlsplit(raw_path)
        path = parsed.path
        query = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))

        if method == "GET" and path == "/health":
            state = self.store.list_state()
            payload = {
                "status": "ok",
                "service": "twilio-voice-oncall-agent",
                "voice_mode": self.default_voice_mode,
                "conversation_relay_ws": self.build_relay_ws_url(),
                "twilio_dry_run": self.call_adapter.dry_run,
                "signature_enforced": bool(self.twilio_auth_token),
                "counts": state["counts"],
            }
            return 200, "application/json; charset=utf-8", json.dumps(payload).encode("utf-8")

        if method == "GET" and path == "/incidents":
            state = self.store.list_state()
            return 200, "application/json; charset=utf-8", json.dumps(
                state, ensure_ascii=False, indent=2
            ).encode("utf-8")

        if method == "POST" and path == "/alert/trigger":
            return self._handle_alert_trigger(raw_body)

        if method == "POST" and path == "/voice/twiml":
            return self._handle_voice_twiml(raw_path, query, headers, raw_body)

        if method == "POST" and path == "/voice/action":
            return self._handle_voice_action(raw_path, query, headers, raw_body)

        err = {"error": "not_found", "path": path}
        return 404, "application/json; charset=utf-8", json.dumps(err).encode("utf-8")

    def _handle_alert_trigger(self, raw_body: bytes) -> tuple[int, str, bytes]:
        from agent_core import validate_alert_payload

        try:
            body_obj = json.loads(raw_body.decode("utf-8"))
            alert = validate_alert_payload(body_obj)
        except Exception as exc:
            err = {"error": "invalid_alert_payload", "detail": str(exc)}
            return 400, "application/json; charset=utf-8", json.dumps(err).encode("utf-8")

        diagnosis = self.briefing.generate(alert)
        incident, op_token = self.store.create_incident(alert, diagnosis)
        twiml_url = self.build_twiml_url(incident["id"], op_token)
        gather_twiml_url = self.build_twiml_url(incident["id"], op_token, mode="gather")
        call_result = self.call_adapter.place_call(alert["oncall_phone"], twiml_url)
        updated_incident = self.store.record_call_dispatch(incident["id"], call_result)

        self.store.append_audit_log(
            incident_id=incident["id"],
            call_sid=call_result["call_sid"],
            endpoint="/alert/trigger",
            input_mode="webhook_json",
            raw_input=alert["alert_type"] or alert["summary"],
            matched_intent="initiate_oncall_voice",
            signature_status="internal_trigger",
            outcome=f"call_{call_result['mode']}",
            detail={
                "generator_source": diagnosis["generator_source"],
                "action_code": diagnosis["action_code"],
                "twiml_url": twiml_url,
                "relay_ws_url": self.build_relay_ws_url(),
            },
        )

        resp = {
            "incident": updated_incident,
            "call": call_result,
            "op_token": op_token,
            "twiml_url": twiml_url,
            "gather_twiml_url": gather_twiml_url,
            "relay_ws_url": self.build_relay_ws_url(),
            "action_url": self.build_action_url(incident["id"], op_token),
        }
        return 201, "application/json; charset=utf-8", json.dumps(
            resp, ensure_ascii=False
        ).encode("utf-8")

    def _parse_form_body(self, raw_body: bytes) -> dict[str, str]:
        decoded = raw_body.decode("utf-8", errors="replace")
        return {
            k: v
            for k, v in urllib.parse.parse_qsl(decoded, keep_blank_values=True)
        }

    def _handle_voice_twiml(
        self,
        raw_path: str,
        query: dict[str, str],
        headers: dict[str, str],
        raw_body: bytes,
    ) -> tuple[int, str, bytes]:
        post_params = self._parse_form_body(raw_body)
        incident_id = query.get("incident_id") or post_params.get("incident_id", "")
        op_token = query.get("op_token") or post_params.get("op_token", "")
        call_sid = post_params.get("CallSid", "")
        mode = (
            query.get("mode") or post_params.get("mode") or self.default_voice_mode
        ).strip().lower()

        sig_ok, sig_status = self._verify_twilio_request(raw_path, headers, post_params)
        if not sig_ok:
            self.store.append_audit_log(
                incident_id=incident_id or "unknown",
                call_sid=call_sid,
                endpoint="/voice/twiml",
                input_mode="webhook",
                raw_input="",
                matched_intent="fetch_twiml",
                signature_status=sig_status,
                outcome="rejected_signature",
                detail={"path": raw_path},
            )
            err = {"error": "invalid_twilio_signature"}
            return 403, "application/json; charset=utf-8", json.dumps(err).encode("utf-8")

        incident = self.store.get_incident(incident_id, include_secrets=True)
        if incident is None:
            xml = build_final_twiml("Incident not found. Goodbye.")
            return 404, "text/xml; charset=utf-8", xml.encode("utf-8")

        valid, reason = verify_op_token(
            secret=self.token_secret,
            incident_id=incident_id,
            expected_nonce=incident["op_token_nonce"],
            expected_expires_at=incident["op_token_expires_at"],
            token=op_token,
        )
        if not valid:
            self.store.append_audit_log(
                incident_id=incident_id,
                call_sid=call_sid or incident["call_sid"],
                endpoint="/voice/twiml",
                input_mode="webhook",
                raw_input="",
                matched_intent="fetch_twiml",
                signature_status=sig_status,
                outcome="rejected_op_token",
                detail={"reason": reason},
            )
            err = {"error": "invalid_or_expired_op_token", "reason": reason}
            return 403, "application/json; charset=utf-8", json.dumps(err).encode("utf-8")

        if incident["op_token_used_at"] is not None:
            xml = build_final_twiml(
                f"Incident for {incident['service']} is already {incident['status']}. Goodbye."
            )
            return 200, "text/xml; charset=utf-8", xml.encode("utf-8")

        spoken_prompt = self.build_spoken_brief(incident)
        if mode == "gather":
            action_url = self.build_action_url(incident_id, op_token)
            xml = build_gather_twiml(action_url=action_url, spoken_prompt=spoken_prompt)
            outcome = "served_gather_twiml"
            detail = {"mode": "gather", "action_url": action_url}
        else:
            ws_url = self.build_relay_ws_url()
            xml = build_conversation_relay_twiml(
                ws_url=ws_url,
                welcome_greeting=spoken_prompt,
                incident_id=incident_id,
                op_token=op_token,
            )
            outcome = "served_relay_twiml"
            detail = {"mode": "relay", "ws_url": ws_url}

        self.store.append_audit_log(
            incident_id=incident_id,
            call_sid=call_sid or incident["call_sid"],
            endpoint="/voice/twiml",
            input_mode="webhook",
            raw_input=mode,
            matched_intent="serve_twiml",
            signature_status=sig_status,
            outcome=outcome,
            detail=detail,
        )
        return 200, "text/xml; charset=utf-8", xml.encode("utf-8")

    def _handle_voice_action(
        self,
        raw_path: str,
        query: dict[str, str],
        headers: dict[str, str],
        raw_body: bytes,
    ) -> tuple[int, str, bytes]:
        post_params = self._parse_form_body(raw_body)
        incident_id = query.get("incident_id") or post_params.get("incident_id", "")
        op_token = query.get("op_token") or post_params.get("op_token", "")
        call_sid = post_params.get("CallSid", "")
        digits = post_params.get("Digits", "")
        speech_result = post_params.get("SpeechResult", "")

        sig_ok, sig_status = self._verify_twilio_request(raw_path, headers, post_params)
        if not sig_ok:
            self.store.append_audit_log(
                incident_id=incident_id or "unknown",
                call_sid=call_sid,
                endpoint="/voice/action",
                input_mode="dtmf" if digits else "speech",
                raw_input=digits or speech_result,
                matched_intent="unverified",
                signature_status=sig_status,
                outcome="rejected_signature",
                detail={"path": raw_path},
            )
            err = {"error": "invalid_twilio_signature"}
            return 403, "application/json; charset=utf-8", json.dumps(err).encode("utf-8")

        resolution = self.store.process_voice_action(
            incident_id=incident_id,
            op_token=op_token,
            call_sid=call_sid,
            digits=digits,
            speech_result=speech_result,
            signature_status=sig_status,
            executor=self.executor,
            endpoint="/voice/action",
        )

        if resolution.status_code == 403:
            err = {"error": resolution.outcome, "detail": resolution.message}
            return 403, "application/json; charset=utf-8", json.dumps(err).encode("utf-8")
        if resolution.status_code == 404:
            xml = build_final_twiml(resolution.message)
            return 404, "text/xml; charset=utf-8", xml.encode("utf-8")

        if resolution.next_op_token:
            next_action_url = self.build_action_url(incident_id, resolution.next_op_token)
            prompt = (
                f"{resolution.message} "
                "Press 1 or say approve to execute safe remediation, "
                "press 2 to escalate, or press 9 to replay again."
            )
            xml = build_gather_twiml(action_url=next_action_url, spoken_prompt=prompt)
            return 200, "text/xml; charset=utf-8", xml.encode("utf-8")

        xml = build_final_twiml(resolution.message)
        return 200, "text/xml; charset=utf-8", xml.encode("utf-8")

    def handle_relay_websocket(
        self, rfile: Any, wfile: Any, sig_status: str
    ) -> None:
        """Serve Twilio ConversationRelay WebSocket JSON turns on /voice/relay."""
        bound_incident_id = ""
        current_op_token = ""
        call_sid = ""
        session_id = ""
        prompt_chunks: list[str] = []

        while True:
            try:
                opcode, raw_data = ws_recv_message(
                    rfile, wfile_for_pong=wfile, require_masked=True
                )
            except (EOFError, TimeoutError, socket.timeout):
                break
            except ValueError as exc:
                ws_send_json(
                    wfile,
                    {"type": "text", "token": f"Protocol error: {exc}", "last": True},
                )
                ws_send_json(wfile, {"type": "end"})
                ws_send_frame(wfile, opcode=0x8, payload=struct.pack("!H", 1002))
                break

            if opcode == 0x8:
                ws_send_frame(wfile, opcode=0x8, payload=struct.pack("!H", 1000))
                break
            if opcode != 0x1:
                continue

            try:
                msg = json.loads(raw_data.decode("utf-8"))
            except json.JSONDecodeError:
                ws_send_json(
                    wfile,
                    {
                        "type": "text",
                        "token": "Invalid JSON message received. Please repeat.",
                        "last": True,
                    },
                )
                continue

            msg_type = str(msg.get("type") or "").strip().lower()

            if msg_type == "setup":
                session_id = str(msg.get("sessionId") or "")
                call_sid = str(msg.get("callSid") or "")
                custom = msg.get("customParameters") or {}
                if not isinstance(custom, dict):
                    custom = {}
                bound_incident_id = str(custom.get("incident_id") or "")
                current_op_token = str(custom.get("op_token") or "")

                incident = self.store.get_incident(
                    bound_incident_id, include_secrets=True
                )
                if incident is None:
                    self.store.append_audit_log(
                        incident_id=bound_incident_id or "unknown",
                        call_sid=call_sid,
                        endpoint="/voice/relay",
                        input_mode="ws_setup",
                        raw_input=session_id,
                        matched_intent="bind_session",
                        signature_status=sig_status,
                        outcome="incident_not_found",
                        detail={},
                    )
                    ws_send_json(
                        wfile,
                        {
                            "type": "text",
                            "token": "Incident identifier not found. Goodbye.",
                            "last": True,
                        },
                    )
                    ws_send_json(wfile, {"type": "end"})
                    ws_send_frame(wfile, opcode=0x8, payload=struct.pack("!H", 1008))
                    break

                valid, reason = verify_op_token(
                    secret=self.token_secret,
                    incident_id=bound_incident_id,
                    expected_nonce=incident["op_token_nonce"],
                    expected_expires_at=incident["op_token_expires_at"],
                    token=current_op_token,
                )
                if not valid:
                    self.store.append_audit_log(
                        incident_id=bound_incident_id,
                        call_sid=call_sid or incident["call_sid"],
                        endpoint="/voice/relay",
                        input_mode="ws_setup",
                        raw_input=session_id,
                        matched_intent="bind_session",
                        signature_status=sig_status,
                        outcome="rejected_op_token",
                        detail={"reason": reason},
                    )
                    ws_send_json(
                        wfile,
                        {
                            "type": "text",
                            "token": f"Rejected invalid or expired operation token: {reason}.",
                            "last": True,
                        },
                    )
                    ws_send_json(wfile, {"type": "end"})
                    ws_send_frame(wfile, opcode=0x8, payload=struct.pack("!H", 1008))
                    break

                if incident["op_token_used_at"] is not None:
                    self.store.append_audit_log(
                        incident_id=bound_incident_id,
                        call_sid=call_sid or incident["call_sid"],
                        endpoint="/voice/relay",
                        input_mode="ws_setup",
                        raw_input=session_id,
                        matched_intent="bind_session",
                        signature_status=sig_status,
                        outcome="deduplicated_noop",
                        detail={"prior_status": incident["status"]},
                    )
                    ws_send_json(
                        wfile,
                        {
                            "type": "text",
                            "token": (
                                f"Action for {incident['service']} was already processed earlier. "
                                "Duplicate session safely ignored."
                            ),
                            "last": True,
                        },
                    )
                    ws_send_json(wfile, {"type": "end"})
                    ws_send_frame(wfile, opcode=0x8, payload=struct.pack("!H", 1000))
                    break

                self.store.append_audit_log(
                    incident_id=bound_incident_id,
                    call_sid=call_sid or incident["call_sid"],
                    endpoint="/voice/relay",
                    input_mode="ws_setup",
                    raw_input=session_id,
                    matched_intent="bind_session",
                    signature_status=sig_status,
                    outcome="session_bound",
                    detail={"session_id": session_id},
                )
                continue

            if msg_type == "interrupt":
                utterance = str(msg.get("utteranceUntilInterrupt") or "")
                prompt_chunks.clear()
                self.store.append_audit_log(
                    incident_id=bound_incident_id or "unknown",
                    call_sid=call_sid,
                    endpoint="/voice/relay",
                    input_mode="ws_interrupt",
                    raw_input=utterance[:200],
                    matched_intent="caller_barge_in",
                    signature_status=sig_status,
                    outcome="interrupted",
                    detail={"session_id": session_id},
                )
                continue

            if not bound_incident_id:
                ws_send_json(
                    wfile,
                    {
                        "type": "text",
                        "token": "Session not initialized. Send setup first.",
                        "last": True,
                    },
                )
                ws_send_json(wfile, {"type": "end"})
                ws_send_frame(wfile, opcode=0x8, payload=struct.pack("!H", 1008))
                break

            digits = ""
            speech_result = ""
            if msg_type == "prompt":
                chunk = str(msg.get("voicePrompt") or "")
                prompt_chunks.append(chunk)
                if not bool(msg.get("last", True)):
                    continue
                speech_result = " ".join(p for p in prompt_chunks if p).strip()
                prompt_chunks.clear()
            elif msg_type == "dtmf":
                digits = str(msg.get("digit") or "")
            else:
                continue

            resolution = self.store.process_voice_action(
                incident_id=bound_incident_id,
                op_token=current_op_token,
                call_sid=call_sid,
                digits=digits,
                speech_result=speech_result,
                signature_status=sig_status,
                executor=self.executor,
                endpoint="/voice/relay",
            )
            if resolution.next_op_token:
                current_op_token = resolution.next_op_token
                reply_text = (
                    f"{resolution.message} "
                    "Press 1 or say approve to execute safe remediation, "
                    "press 2 to escalate, or press 9 to replay again."
                )
                ws_send_json(wfile, {"type": "text", "token": reply_text, "last": True})
                continue

            ws_send_json(
                wfile, {"type": "text", "token": resolution.message, "last": True}
            )
            ws_send_json(wfile, {"type": "end"})
            ws_send_frame(wfile, opcode=0x8, payload=struct.pack("!H", 1000))
            break


def create_http_server(
    app: VoiceOncallApp, host: str = "127.0.0.1", port: int = 8088
) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer bound to the given VoiceOncallApp."""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/voice/relay":
                self._handle_websocket_upgrade()
                return
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def _handle_websocket_upgrade(self) -> None:
            headers = {k: v for k, v in self.headers.items()}
            upgrade = (headers.get("Upgrade") or headers.get("upgrade") or "").lower()
            sec_key = headers.get("Sec-WebSocket-Key") or headers.get(
                "sec-websocket-key"
            )
            if upgrade != "websocket" or not sec_key:
                body = json.dumps({"error": "websocket_upgrade_required"}).encode(
                    "utf-8"
                )
                self.send_response(426)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            sig_ok, sig_status = app._verify_twilio_request(self.path, headers, {})
            if not sig_ok:
                app.store.append_audit_log(
                    incident_id="unknown",
                    call_sid="",
                    endpoint="/voice/relay",
                    input_mode="ws_handshake",
                    raw_input="",
                    matched_intent="connect_relay",
                    signature_status=sig_status,
                    outcome="rejected_signature",
                    detail={"path": self.path},
                )
                body = json.dumps({"error": "invalid_twilio_signature"}).encode("utf-8")
                self.send_response(403)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            accept = compute_ws_accept(sec_key)
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.wfile.flush()
            self.close_connection = True
            self.connection.settimeout(10.0)
            app.handle_relay_websocket(self.rfile, self.wfile, sig_status=sig_status)

        def _dispatch(self, method: str) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            raw_body = self.rfile.read(length) if length > 0 else b""
            headers = {k: v for k, v in self.headers.items()}
            status, content_type, body = app.handle_request(
                method=method,
                raw_path=self.path,
                headers=headers,
                raw_body=raw_body,
            )
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    return ThreadingHTTPServer((host, port), Handler)


def _http_json(
    url: str, method: str = "GET", payload: dict[str, Any] | None = None
) -> tuple[int, dict[str, Any]]:
    data = None
    headers: dict[str, str] = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        try:
            return err.code, json.loads(err.read().decode("utf-8"))
        finally:
            err.close()


def _signed_twilio_post(
    url: str, auth_token: str, params: dict[str, str]
) -> tuple[int, str, str]:
    sig = compute_twilio_signature(auth_token, url, params)
    encoded = urllib.parse.urlencode(params).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=encoded,
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Twilio-Signature": sig,
        },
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


def run_demo() -> int:
    """Start local server on an ephemeral port and replay ConversationRelay + Gather demo."""
    demo_auth_token = "demo-twilio-auth-token-2026"
    with tempfile.TemporaryDirectory(prefix="voice_oncall_demo_") as tmp_dir:
        db_path = Path(tmp_dir) / "demo_incidents.db"
        app = VoiceOncallApp(
            db_path=db_path,
            public_base_url="http://127.0.0.1:0",
            twilio_account_sid="AC_DEMO_TRIAL_0001",
            twilio_auth_token=demo_auth_token,
            twilio_dry_run=True,
            token_secret="demo-internal-hmac-secret",
        )
        server = create_http_server(app, host="127.0.0.1", port=0)
        port = server.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        app.public_base_url = base_url

        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            print("=== Voice AI On-Call Incident Responder — Native ConversationRelay Demo ===")
            print(f"[server] Listening on {base_url} (ws={app.build_relay_ws_url()}, dry-run=True, HMAC-SHA1)\n")

            # Scenario 1: Primary ConversationRelay WebSocket path
            status, alert1 = _http_json(
                f"{base_url}/alert/trigger",
                method="POST",
                payload={
                    "service": "sub2api-gateway-prod",
                    "severity": "P0",
                    "alert_type": "sub2api_upstream_5xx",
                    "oncall_phone": "+15550108888",
                    "metrics": {"http_5xx_rate": "38.4%", "tp99_ms": 4820, "healthy_backends": 1},
                },
            )
            inc1_id = alert1["incident"]["id"]
            call1_sid = alert1["call"]["call_sid"]
            print(f"1) Triggered P0 sub2api alert ({status}): id={inc1_id}, call_sid={call1_sid}")

            status, _, relay_xml = _signed_twilio_post(
                alert1["twiml_url"],
                demo_auth_token,
                {"CallSid": call1_sid, "CallStatus": "in-progress"},
            )
            relay_el = ET.fromstring(relay_xml).find("./Connect/ConversationRelay")
            params = {
                p.attrib["name"]: p.attrib["value"]
                for p in relay_el.findall("Parameter")
            }
            print(f"2) POST /voice/twiml ({status}) -> <ConversationRelay url=\"{relay_el.attrib['url']}\" dtmfDetection=\"{relay_el.attrib['dtmfDetection']}\">")

            ws_sig = compute_twilio_signature(demo_auth_token, app.build_relay_ws_url(), {})
            with RelayWebSocketClient(
                "127.0.0.1",
                port,
                path="/voice/relay",
                extra_headers={"X-Twilio-Signature": ws_sig},
            ) as ws:
                ws.send_json(
                    {
                        "type": "setup",
                        "sessionId": "VX_DEMO_SESSION_01",
                        "callSid": call1_sid,
                        "customParameters": params,
                    }
                )
                ws.send_json({"type": "interrupt", "utteranceUntilInterrupt": "P0 alert"})
                ws.send_json({"type": "dtmf", "digit": "9"})
                replay_frames = ws.recv_until_end_or_idle()
                print(f"3) WS interrupt + dtmf('9') -> {replay_frames[0]['token']}")

                ws.send_json(
                    {
                        "type": "prompt",
                        "voicePrompt": "不要切流，先别执行 do not approve",
                        "last": True,
                    }
                )
                neg_frames = ws.recv_until_end_or_idle()
                print(f"4) WS negation guard -> {neg_frames[0]['token']}")

                ws.send_json(
                    {
                        "type": "prompt",
                        "voicePrompt": "确认，立即切流 approve failover",
                        "last": True,
                    }
                )
                done_frames = ws.recv_until_end_or_idle()
                print(f"5) WS speech approve -> {[f['type'] for f in done_frames]} | {done_frames[0]['token']}\n")

            # Scenario 2: Legacy <Gather mode=gather> compatibility + Tamper block (403) + Dedup
            status, alert2 = _http_json(
                f"{base_url}/alert/trigger",
                method="POST",
                payload={
                    "service": "k8s-worker-hz-04",
                    "severity": "P0",
                    "alert_type": "k8s_node_oom_dstate",
                    "metrics": {"d_state_procs": 7, "oom_kills_5m": 4, "mem_used": "97.8%"},
                },
            )
            inc2_id = alert2["incident"]["id"]
            print(f"6) Triggered P0 K8s OOM/D-state alert ({status}): id={inc2_id}")

            status, _, gather_xml = _signed_twilio_post(
                alert2["gather_twiml_url"],
                demo_auth_token,
                {"CallSid": alert2["call"]["call_sid"], "CallStatus": "in-progress"},
            )
            gather_action = ET.fromstring(gather_xml).find("Gather").attrib["action"]
            print(f"7) POST /voice/twiml?mode=gather ({status}) -> <Gather input=\"dtmf speech\">")

            tamper_req = urllib.request.Request(
                gather_action,
                data=urllib.parse.urlencode({"CallSid": alert2["call"]["call_sid"], "Digits": "1"}).encode("utf-8"),
                method="POST",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "X-Twilio-Signature": "FORGED_SIGNATURE==",
                },
            )
            try:
                with urllib.request.urlopen(tamper_req, timeout=5.0):
                    pass
            except urllib.error.HTTPError as err:
                try:
                    print(f"8) Tampered X-Twilio-Signature rejected ({err.code}): {err.read().decode('utf-8')}")
                finally:
                    err.close()

            status, _, dtmf_xml = _signed_twilio_post(
                gather_action,
                demo_auth_token,
                {"CallSid": alert2["call"]["call_sid"], "Digits": "1"},
            )
            print(f"9) Valid DTMF '1' approve ({status}) -> {ET.fromstring(dtmf_xml).find('Say').text}")

            status, _, dup_xml = _signed_twilio_post(
                gather_action,
                demo_auth_token,
                {"CallSid": alert2["call"]["call_sid"], "Digits": "1"},
            )
            print(f"10) Duplicate callback retry ({status}) -> {ET.fromstring(dup_xml).find('Say').text}\n")

            _, health = _http_json(f"{base_url}/health")
            _, state = _http_json(f"{base_url}/incidents")
            print("=== Final Health & SQLite Audit Summary ===")
            print(json.dumps(health, indent=2))
            print(f"Incidents remediated: {sum(1 for i in state['incidents'] if i['status'] == 'remediated')}/{len(state['incidents'])}")
            print(f"Idempotent runbook executions recorded: {len(state['runbook_executions'])}")
            print(f"Audit events recorded: {len(state['audit_logs'])}")
            return 0
        finally:
            server.shutdown()
            server.server_close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Voice AI On-Call Incident Responder Server")
    parser.add_argument("--demo", action="store_true", help="Run full local simulated on-call demo and exit.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1).")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8088")), help="Bind port (default 8088).")
    parser.add_argument(
        "--db",
        default=str(Path(__file__).resolve().parent / ".data" / "oncall_incidents.db"),
        help="SQLite database file path.",
    )
    args = parser.parse_args()

    if args.demo:
        return run_demo()

    public_base = os.environ.get("PUBLIC_BASE_URL") or f"http://{args.host}:{args.port}"
    dry_run_env = os.environ.get("TWILIO_DRY_RUN", "1").strip().lower()
    dry_run = dry_run_env not in ("0", "false", "no")

    app = VoiceOncallApp(
        db_path=args.db,
        public_base_url=public_base,
        twilio_account_sid=os.environ.get("TWILIO_ACCOUNT_SID", ""),
        twilio_auth_token=os.environ.get("TWILIO_AUTH_TOKEN", ""),
        twilio_from_number=os.environ.get("TWILIO_FROM_NUMBER", DEFAULT_TWILIO_FROM_NUMBER),
        twilio_api_base_url=os.environ.get("TWILIO_API_BASE_URL", DEFAULT_TWILIO_API_BASE_URL),
        twilio_dry_run=dry_run,
        openrouter_api_key=os.environ.get("OPENROUTER_API_KEY", ""),
        openrouter_model=os.environ.get("OPENROUTER_MODEL", ""),
        openrouter_base_url=os.environ.get("OPENROUTER_BASE_URL", ""),
        default_voice_mode=os.environ.get("TWILIO_VOICE_MODE", "relay"),
    )
    server = create_http_server(app, host=args.host, port=args.port)
    print(
        f"Voice AI On-Call Server listening on http://{args.host}:{args.port} "
        f"(mode={app.default_voice_mode}, ws={app.build_relay_ws_url()}, dry_run={app.call_adapter.dry_run})"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
