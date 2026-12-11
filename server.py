#!/usr/bin/env python3
"""HTTP Webhook, TwiML, ConversationRelay & Media Streams WebSocket & Console Server.

Zero third-party dependencies: standard Python 3 library only.
Supports:
  - GET  /                    (Judge & Live Demo SRE Ops Incident Console)
  - GET  /api/incidents       (Masked incidents, audit logs & console metadata)
  - POST /api/trigger-call    (Passcode & cooldown-guarded live Twilio call trigger)
  - POST /alert/trigger       (Ingest P0 alert JSON, dry-run or live call)
  - POST /voice/incoming      (Inbound Twilio dial-in webhook -> active incident TwiML)
  - POST /voice/twiml         (ConversationRelay, Media Streams, or Gather XML)
  - GET  /voice/relay         (RFC 6455 WebSocket for Twilio ConversationRelay)
  - GET  /voice/stream        (RFC 6455 WebSocket for Twilio Media Streams)
  - POST /voice/action        (<Gather> callback fallback)
  - GET  /health              (Read-only status & WebSocket endpoints)
  - `python3 server.py --demo`
  - `python3 server.py --check-twilio`
  - `python3 server.py --provision-number`
  - `python3 server.py --configure-webhook <https_base_url>`
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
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
    DEFAULT_LOCAL_ENV_FILE,
    DEFAULT_SECRETS_FILE,
    DEFAULT_TWILIO_API_BASE_URL,
    DEFAULT_TWILIO_FROM_NUMBER,
    BriefingGenerator,
    IncidentStore,
    SafeRunbookExecutor,
    TwilioCallAdapter,
    TwilioRestClient,
    analyze_mulaw_frame,
    auto_load_env,
    compute_twilio_signature,
    format_public_dial_in,
    mask_phone_number,
    synthesize_mulaw_chime,
    validate_alert_payload,
    verify_op_token,
    verify_twilio_signature,
)

VOICE_NAME = "Polly.Joanna"
VALID_VOICE_MODES = ("relay", "stream", "gather")
SPEECH_HINTS = (
    "approve,approved,confirm,failover,escalate,replay,确认,切流,执行,升级,复播"
)
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_WS_PAYLOAD_BYTES = 1024 * 1024
DEFAULT_INBOUND_ALERT: dict[str, Any] = {
    "service": "sub2api-gateway-prod",
    "severity": "P0",
    "alert_type": "sub2api_upstream_5xx",
    "summary": "Upstream relay 5xx rate spiked above 35% SLO threshold.",
    "oncall_phone": "inbound_caller",
    "metrics": {"http_5xx_rate": "38.4%", "tp99_ms": 4820, "healthy_backends": 1},
}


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


def build_media_stream_twiml(
    ws_url: str,
    spoken_prompt: str,
    incident_id: str,
    op_token: str,
) -> str:
    """Build compliant Twilio <Response><Say>...</Say><Connect><Stream> XML."""
    response = ET.Element("Response")
    say = ET.SubElement(response, "Say", {"voice": VOICE_NAME})
    say.text = spoken_prompt
    connect = ET.SubElement(response, "Connect")
    stream = ET.SubElement(connect, "Stream", {"url": ws_url})
    ET.SubElement(stream, "Parameter", {"name": "incident_id", "value": incident_id})
    ET.SubElement(stream, "Parameter", {"name": "op_token", "value": op_token})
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

    def recv_until_mark(
        self, mark_prefix: str | None = None, max_frames: int = 32
    ) -> list[dict[str, Any]]:
        """Read Media Streams JSON frames until a matching 'mark' event or EOF."""
        frames: list[dict[str, Any]] = []
        for _ in range(max_frames):
            msg = self.recv_json()
            if msg is None:
                break
            frames.append(msg)
            if msg.get("event") == "mark":
                mark_name = str((msg.get("mark") or {}).get("name") or "")
                if mark_prefix is None or mark_name.startswith(mark_prefix):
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
        demo_passcode: str = "",
        default_to_number: str = "",
        call_cooldown_seconds: float = 30.0,
    ) -> None:
        self.public_base_url = public_base_url.rstrip("/")
        self.twilio_account_sid = twilio_account_sid.strip()
        self.twilio_auth_token = twilio_auth_token.strip()
        self.configured_from_number = (twilio_from_number or "").strip()
        self.twilio_api_base_url = twilio_api_base_url.rstrip("/")
        self.token_secret = (
            token_secret or os.environ.get("ONCALL_TOKEN_SECRET") or secrets.token_hex(24)
        )
        normalized_mode = default_voice_mode.strip().lower()
        self.default_voice_mode = (
            normalized_mode if normalized_mode in VALID_VOICE_MODES else "relay"
        )
        self.demo_passcode = demo_passcode.strip()
        self.default_to_number = default_to_number.strip()
        self.call_cooldown_seconds = max(0.0, float(call_cooldown_seconds))
        self._trigger_lock = threading.Lock()
        self._last_trigger_call_monotonic: float | None = None

        self.store = IncidentStore(db_path=db_path, token_secret=self.token_secret)
        self.briefing = BriefingGenerator(
            openrouter_api_key=openrouter_api_key,
            openrouter_model=openrouter_model or None,
            openrouter_base_url=openrouter_base_url or None,
        )
        self.call_adapter = TwilioCallAdapter(
            account_sid=self.twilio_account_sid,
            auth_token=self.twilio_auth_token,
            from_number=self.configured_from_number or DEFAULT_TWILIO_FROM_NUMBER,
            api_base_url=self.twilio_api_base_url,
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

    def _ws_scheme_and_netloc(self) -> tuple[str, str]:
        parsed = urllib.parse.urlsplit(self.public_base_url)
        is_local_http = parsed.scheme == "http" and (
            "127.0.0.1" in parsed.netloc or "localhost" in parsed.netloc
        )
        return ("ws" if is_local_http else "wss"), parsed.netloc

    def build_relay_ws_url(self) -> str:
        ws_scheme, netloc = self._ws_scheme_and_netloc()
        return f"{ws_scheme}://{netloc}/voice/relay"

    def build_stream_ws_url(self) -> str:
        ws_scheme, netloc = self._ws_scheme_and_netloc()
        return f"{ws_scheme}://{netloc}/voice/stream"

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

        if method == "GET" and path == "/":
            return 200, "text/html; charset=utf-8", render_judge_console_html().encode(
                "utf-8"
            )

        if method == "GET" and path == "/health":
            state = self.store.list_state()
            payload = {
                "status": "ok",
                "service": "twilio-voice-oncall-agent",
                "voice_mode": self.default_voice_mode,
                "conversation_relay_ws": self.build_relay_ws_url(),
                "media_stream_ws": self.build_stream_ws_url(),
                "dial_in_number": format_public_dial_in(self.configured_from_number),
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

        if method == "GET" and path == "/api/incidents":
            return self._handle_api_incidents()

        if method == "POST" and path == "/api/trigger-call":
            return self._handle_api_trigger_call(headers, raw_body)

        if method == "POST" and path == "/alert/trigger":
            return self._handle_alert_trigger(raw_body)

        if method == "POST" and path == "/voice/incoming":
            return self._handle_voice_incoming(raw_path, query, headers, raw_body)

        if method == "POST" and path == "/voice/twiml":
            return self._handle_voice_twiml(raw_path, query, headers, raw_body)

        if method == "POST" and path == "/voice/action":
            return self._handle_voice_action(raw_path, query, headers, raw_body)

        err = {"error": "not_found", "path": path}
        return 404, "application/json; charset=utf-8", json.dumps(err).encode("utf-8")

    def _masked_incidents_state(self) -> dict[str, Any]:
        state = self.store.list_state()
        masked_incidents: list[dict[str, Any]] = []
        for inc in state["incidents"]:
            copy_inc = dict(inc)
            phone = str(copy_inc.get("oncall_phone") or "")
            if phone != "inbound_caller":
                copy_inc["oncall_phone"] = mask_phone_number(phone)
            if isinstance(copy_inc.get("alert_payload"), dict):
                ap = dict(copy_inc["alert_payload"])
                ap_phone = str(ap.get("oncall_phone") or "")
                if ap_phone and ap_phone != "inbound_caller":
                    ap["oncall_phone"] = mask_phone_number(ap_phone)
                copy_inc["alert_payload"] = ap
            masked_incidents.append(copy_inc)
        state["incidents"] = masked_incidents
        return state

    def _handle_api_incidents(self) -> tuple[int, str, bytes]:
        state = self._masked_incidents_state()
        dial_in_configured = bool(
            self.configured_from_number
            and self.configured_from_number != DEFAULT_TWILIO_FROM_NUMBER
        )
        payload = {
            **state,
            "active_incident": state["incidents"][0] if state["incidents"] else None,
            "voice_mode": self.default_voice_mode,
            "dial_in_number": format_public_dial_in(self.configured_from_number),
            "dial_in_configured": dial_in_configured,
            "relay_ws_url": self.build_relay_ws_url(),
            "stream_ws_url": self.build_stream_ws_url(),
            "signature_enforced": bool(self.twilio_auth_token),
            "passcode_configured": bool(self.demo_passcode),
            "cooldown_seconds": self.call_cooldown_seconds,
        }
        return 200, "application/json; charset=utf-8", json.dumps(
            payload, ensure_ascii=False, indent=2
        ).encode("utf-8")

    def _handle_api_trigger_call(
        self, headers: dict[str, str], raw_body: bytes
    ) -> tuple[int, str, bytes]:
        try:
            body = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
            if not isinstance(body, dict):
                raise ValueError("Request body must be a JSON object.")
        except Exception as exc:
            return 400, "application/json; charset=utf-8", json.dumps(
                {"error": "invalid_json", "detail": str(exc)}
            ).encode("utf-8")

        if not self.demo_passcode:
            return 403, "application/json; charset=utf-8", json.dumps(
                {
                    "error": "demo_passcode_not_configured",
                    "detail": "Set DEMO_PASSCODE environment variable to enable judge call triggers.",
                }
            ).encode("utf-8")

        supplied_passcode = str(
            body.get("passcode")
            or headers.get("X-Demo-Passcode")
            or headers.get("x-demo-passcode")
            or ""
        )
        if not hmac.compare_digest(supplied_passcode, self.demo_passcode):
            return 403, "application/json; charset=utf-8", json.dumps(
                {"error": "invalid_passcode", "detail": "Invalid demo passcode."}
            ).encode("utf-8")

        missing: list[str] = []
        if not self.twilio_account_sid:
            missing.append("TWILIO_ACCOUNT_SID")
        if not self.twilio_auth_token:
            missing.append("TWILIO_AUTH_TOKEN")
        if (
            not self.configured_from_number
            or self.configured_from_number == DEFAULT_TWILIO_FROM_NUMBER
        ):
            missing.append("TWILIO_FROM_NUMBER")

        to_number = str(body.get("to_number") or self.default_to_number or "").strip()
        if not to_number:
            missing.append("to_number (or ONCALL_TEST_TO_NUMBER)")
        elif not re.fullmatch(r"\+[1-9]\d{6,14}", to_number):
            missing.append("valid E.164 to_number")

        parsed_pub = urllib.parse.urlsplit(self.public_base_url)
        if self.twilio_api_base_url == DEFAULT_TWILIO_API_BASE_URL and (
            parsed_pub.scheme != "https"
            or "127.0.0.1" in parsed_pub.netloc
            or "localhost" in parsed_pub.netloc
        ):
            missing.append(
                "PUBLIC_BASE_URL (https:// tunnel required for live Twilio callbacks)"
            )

        if missing:
            return 400, "application/json; charset=utf-8", json.dumps(
                {
                    "error": "missing_twilio_config",
                    "missing": missing,
                    "detail": "Live call prerequisites are incomplete.",
                }
            ).encode("utf-8")

        scenario = str(
            body.get("scenario") or body.get("alert_type") or "sub2api_upstream_5xx"
        ).strip()
        service_map = {
            "sub2api_upstream_5xx": "sub2api-gateway-prod",
            "k8s_node_oom_dstate": "k8s-worker-hz-04",
            "disk_full": "etcd-node-02",
        }
        metrics_map = {
            "sub2api_upstream_5xx": {"http_5xx_rate": "38.4%", "tp99_ms": 4820},
            "k8s_node_oom_dstate": {"d_state_procs": 7, "oom_kills_5m": 4},
            "disk_full": {"disk_used": "98%", "inode_used": "94%"},
        }
        try:
            alert = validate_alert_payload(
                {
                    "service": body.get("service")
                    or service_map.get(scenario, "sub2api-gateway-prod"),
                    "severity": body.get("severity") or "P0",
                    "alert_type": scenario,
                    "summary": body.get("summary") or "",
                    "oncall_phone": mask_phone_number(to_number),
                    "metrics": body.get("metrics") or metrics_map.get(scenario, {}),
                }
            )
        except ValueError as exc:
            return 400, "application/json; charset=utf-8", json.dumps(
                {"error": "invalid_alert_payload", "detail": str(exc)}
            ).encode("utf-8")

        requested_mode = str(
            body.get("mode") or self.default_voice_mode
        ).strip().lower()
        mode = requested_mode if requested_mode in VALID_VOICE_MODES else self.default_voice_mode

        with self._trigger_lock:
            now_mono = time.monotonic()
            if (
                self._last_trigger_call_monotonic is not None
                and self.call_cooldown_seconds > 0
            ):
                elapsed = now_mono - self._last_trigger_call_monotonic
                if elapsed < self.call_cooldown_seconds:
                    retry_after = round(self.call_cooldown_seconds - elapsed, 1)
                    return 429, "application/json; charset=utf-8", json.dumps(
                        {
                            "error": "rate_limited",
                            "retry_after_seconds": retry_after,
                            "detail": f"Cooldown active; retry in {retry_after}s.",
                        }
                    ).encode("utf-8")
            self._last_trigger_call_monotonic = now_mono

        diagnosis = self.briefing.generate(alert)
        incident, op_token = self.store.create_incident(alert, diagnosis)
        twiml_url = self.build_twiml_url(incident["id"], op_token, mode=mode)
        live_adapter = TwilioCallAdapter(
            account_sid=self.twilio_account_sid,
            auth_token=self.twilio_auth_token,
            from_number=self.configured_from_number,
            api_base_url=self.twilio_api_base_url,
            dry_run=False,
        )
        try:
            call_result = live_adapter.place_call(to_number, twiml_url)
        except Exception as exc:
            masked_err = str(exc).replace(to_number, mask_phone_number(to_number))
            self.store.append_audit_log(
                incident_id=incident["id"],
                call_sid="",
                endpoint="/api/trigger-call",
                input_mode="judge_console",
                raw_input=mode,
                matched_intent="initiate_live_call",
                signature_status="passcode_verified",
                outcome="call_dispatch_failed",
                detail={"error": masked_err[:300]},
            )
            return 502, "application/json; charset=utf-8", json.dumps(
                {
                    "error": "twilio_call_failed",
                    "detail": masked_err,
                    "incident": incident,
                }
            ).encode("utf-8")

        safe_call_result = {
            "mode": call_result["mode"],
            "call_sid": call_result["call_sid"],
            "status": call_result["status"],
            "endpoint": call_result["endpoint"],
            "twiml_url": twiml_url,
            "to_masked": mask_phone_number(to_number),
            "from_masked": format_public_dial_in(self.configured_from_number),
        }
        updated_incident = self.store.record_call_dispatch(
            incident["id"], safe_call_result
        )
        self.store.append_audit_log(
            incident_id=incident["id"],
            call_sid=safe_call_result["call_sid"],
            endpoint="/api/trigger-call",
            input_mode="judge_console",
            raw_input=mode,
            matched_intent="initiate_live_call",
            signature_status="passcode_verified",
            outcome=f"call_{safe_call_result['mode']}",
            detail={
                "voice_mode": mode,
                "to_masked": safe_call_result["to_masked"],
                "twiml_url": twiml_url,
            },
        )
        return 201, "application/json; charset=utf-8", json.dumps(
            {
                "incident": updated_incident,
                "call": safe_call_result,
                "voice_mode": mode,
                "twiml_url": twiml_url,
            },
            ensure_ascii=False,
        ).encode("utf-8")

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
        stream_twiml_url = self.build_twiml_url(
            incident["id"], op_token, mode="stream"
        )
        gather_twiml_url = self.build_twiml_url(
            incident["id"], op_token, mode="gather"
        )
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
                "stream_ws_url": self.build_stream_ws_url(),
            },
        )

        resp = {
            "incident": updated_incident,
            "call": call_result,
            "op_token": op_token,
            "twiml_url": twiml_url,
            "stream_twiml_url": stream_twiml_url,
            "gather_twiml_url": gather_twiml_url,
            "relay_ws_url": self.build_relay_ws_url(),
            "stream_ws_url": self.build_stream_ws_url(),
            "action_url": self.build_action_url(incident["id"], op_token),
        }
        return 201, "application/json; charset=utf-8", json.dumps(
            resp, ensure_ascii=False
        ).encode("utf-8")

    def _render_twiml_for_incident(
        self,
        incident: dict[str, Any],
        op_token: str,
        mode: str,
    ) -> tuple[str, str, dict[str, Any]]:
        spoken_prompt = self.build_spoken_brief(incident)
        if mode == "gather":
            action_url = self.build_action_url(incident["id"], op_token)
            xml = build_gather_twiml(action_url=action_url, spoken_prompt=spoken_prompt)
            return xml, "served_gather_twiml", {"mode": "gather", "action_url": action_url}
        if mode == "stream":
            ws_url = self.build_stream_ws_url()
            xml = build_media_stream_twiml(
                ws_url=ws_url,
                spoken_prompt=spoken_prompt,
                incident_id=incident["id"],
                op_token=op_token,
            )
            return xml, "served_stream_twiml", {"mode": "stream", "ws_url": ws_url}
        ws_url = self.build_relay_ws_url()
        xml = build_conversation_relay_twiml(
            ws_url=ws_url,
            welcome_greeting=spoken_prompt,
            incident_id=incident["id"],
            op_token=op_token,
        )
        return xml, "served_relay_twiml", {"mode": "relay", "ws_url": ws_url}

    def _handle_voice_incoming(
        self,
        raw_path: str,
        query: dict[str, str],
        headers: dict[str, str],
        raw_body: bytes,
    ) -> tuple[int, str, bytes]:
        post_params = self._parse_form_body(raw_body)
        call_sid = post_params.get("CallSid", "")
        mode = (
            query.get("mode") or post_params.get("mode") or self.default_voice_mode
        ).strip().lower()
        if mode not in VALID_VOICE_MODES:
            mode = self.default_voice_mode

        sig_ok, sig_status = self._verify_twilio_request(raw_path, headers, post_params)
        if not sig_ok:
            self.store.append_audit_log(
                incident_id="unknown",
                call_sid=call_sid,
                endpoint="/voice/incoming",
                input_mode="webhook",
                raw_input=mode,
                matched_intent="inbound_dial_in",
                signature_status=sig_status,
                outcome="rejected_signature",
                detail={"path": raw_path},
            )
            return 403, "application/json; charset=utf-8", json.dumps(
                {"error": "invalid_twilio_signature"}
            ).encode("utf-8")

        incident, op_token, created_new = self.store.prepare_inbound_incident(
            call_sid=call_sid,
            default_alert=validate_alert_payload(DEFAULT_INBOUND_ALERT),
            briefing=self.briefing,
        )
        xml, outcome, detail = self._render_twiml_for_incident(
            incident, op_token, mode
        )
        detail["created_new_incident"] = created_new
        self.store.append_audit_log(
            incident_id=incident["id"],
            call_sid=call_sid or incident["call_sid"],
            endpoint="/voice/incoming",
            input_mode="webhook",
            raw_input=mode,
            matched_intent="inbound_dial_in",
            signature_status=sig_status,
            outcome=outcome,
            detail=detail,
        )
        return 200, "text/xml; charset=utf-8", xml.encode("utf-8")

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

        xml, outcome, detail = self._render_twiml_for_incident(
            incident, op_token, mode
        )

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

    def _send_stream_chime_and_mark(
        self,
        wfile: Any,
        stream_sid: str,
        chime_kind: str,
        mark_name: str,
    ) -> None:
        for b64_payload in synthesize_mulaw_chime(kind=chime_kind):
            ws_send_json(
                wfile,
                {
                    "event": "media",
                    "streamSid": stream_sid,
                    "media": {"payload": b64_payload},
                },
            )
        ws_send_json(
            wfile,
            {
                "event": "mark",
                "streamSid": stream_sid,
                "mark": {"name": mark_name},
            },
        )

    def handle_stream_websocket(
        self, rfile: Any, wfile: Any, sig_status: str
    ) -> None:
        """Serve native Twilio Media Streams WebSocket JSON protocol on /voice/stream."""
        bound_incident_id = ""
        current_op_token = ""
        call_sid = ""
        stream_sid = ""
        media_packets = 0
        media_bytes = 0
        vad_speech_frames = 0
        max_rms = 0.0
        received_marks: list[str] = []

        while True:
            try:
                opcode, raw_data = ws_recv_message(
                    rfile, wfile_for_pong=wfile, require_masked=True
                )
            except (EOFError, TimeoutError, socket.timeout):
                break
            except ValueError:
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
                continue

            event = str(msg.get("event") or "").strip().lower()
            if event == "connected":
                continue

            if event == "start":
                start_obj = msg.get("start") or {}
                if not isinstance(start_obj, dict):
                    start_obj = {}
                stream_sid = str(
                    start_obj.get("streamSid") or msg.get("streamSid") or ""
                )
                call_sid = str(start_obj.get("callSid") or "")
                custom = start_obj.get("customParameters") or {}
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
                        endpoint="/voice/stream",
                        input_mode="ws_stream_start",
                        raw_input=stream_sid,
                        matched_intent="bind_stream",
                        signature_status=sig_status,
                        outcome="incident_not_found",
                        detail={},
                    )
                    ws_send_json(
                        wfile,
                        {
                            "event": "mark",
                            "streamSid": stream_sid,
                            "mark": {"name": "error:incident_not_found"},
                        },
                    )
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
                        endpoint="/voice/stream",
                        input_mode="ws_stream_start",
                        raw_input=stream_sid,
                        matched_intent="bind_stream",
                        signature_status=sig_status,
                        outcome="rejected_op_token",
                        detail={"reason": reason},
                    )
                    ws_send_json(
                        wfile,
                        {
                            "event": "mark",
                            "streamSid": stream_sid,
                            "mark": {"name": f"error:{reason}"},
                        },
                    )
                    ws_send_frame(wfile, opcode=0x8, payload=struct.pack("!H", 1008))
                    break

                if incident["op_token_used_at"] is not None:
                    self.store.append_audit_log(
                        incident_id=bound_incident_id,
                        call_sid=call_sid or incident["call_sid"],
                        endpoint="/voice/stream",
                        input_mode="ws_stream_start",
                        raw_input=stream_sid,
                        matched_intent="bind_stream",
                        signature_status=sig_status,
                        outcome="deduplicated_noop",
                        detail={"prior_status": incident["status"]},
                    )
                    self._send_stream_chime_and_mark(
                        wfile,
                        stream_sid=stream_sid,
                        chime_kind="ready",
                        mark_name=f"deduplicated_noop:{bound_incident_id}",
                    )
                    ws_send_frame(wfile, opcode=0x8, payload=struct.pack("!H", 1000))
                    break

                self.store.append_audit_log(
                    incident_id=bound_incident_id,
                    call_sid=call_sid or incident["call_sid"],
                    endpoint="/voice/stream",
                    input_mode="ws_stream_start",
                    raw_input=stream_sid,
                    matched_intent="bind_stream",
                    signature_status=sig_status,
                    outcome="stream_started",
                    detail={"stream_sid": stream_sid},
                )
                self._send_stream_chime_and_mark(
                    wfile,
                    stream_sid=stream_sid,
                    chime_kind="ready",
                    mark_name="stream_ready",
                )
                continue

            if event == "media":
                media_obj = msg.get("media") or {}
                payload_b64 = (
                    str(media_obj.get("payload") or "")
                    if isinstance(media_obj, dict)
                    else ""
                )
                stats = analyze_mulaw_frame(payload_b64)
                media_packets += 1
                media_bytes += stats["byte_length"]
                if stats["rms"] > max_rms:
                    max_rms = float(stats["rms"])
                if stats["is_speech"]:
                    vad_speech_frames += 1
                    if vad_speech_frames == 1 and bound_incident_id:
                        self.store.append_audit_log(
                            incident_id=bound_incident_id,
                            call_sid=call_sid,
                            endpoint="/voice/stream",
                            input_mode="mulaw_vad",
                            raw_input=f"rms={stats['rms']}",
                            matched_intent="voice_activity_detected",
                            signature_status=sig_status,
                            outcome="vad_active",
                            detail={
                                "stream_sid": stream_sid,
                                "rms": stats["rms"],
                                "peak": stats["peak"],
                            },
                        )
                continue

            if event == "dtmf":
                if not bound_incident_id:
                    ws_send_frame(wfile, opcode=0x8, payload=struct.pack("!H", 1008))
                    break
                dtmf_obj = msg.get("dtmf")
                digit = (
                    str(dtmf_obj.get("digit") or "")
                    if isinstance(dtmf_obj, dict)
                    else str(msg.get("digit") or "")
                )
                resolution = self.store.process_voice_action(
                    incident_id=bound_incident_id,
                    op_token=current_op_token,
                    call_sid=call_sid,
                    digits=digit,
                    speech_result="",
                    signature_status=sig_status,
                    executor=self.executor,
                    endpoint="/voice/stream",
                )
                if resolution.status_code == 403:
                    ws_send_json(
                        wfile,
                        {
                            "event": "mark",
                            "streamSid": stream_sid,
                            "mark": {"name": f"rejected_op_token:{bound_incident_id}"},
                        },
                    )
                    ws_send_frame(wfile, opcode=0x8, payload=struct.pack("!H", 1008))
                    break

                if resolution.next_op_token:
                    current_op_token = resolution.next_op_token

                chime_kind = "replay"
                if resolution.outcome in ("remediated", "deduplicated_noop"):
                    chime_kind = "confirm"
                elif resolution.outcome == "escalated":
                    chime_kind = "escalate"

                self._send_stream_chime_and_mark(
                    wfile,
                    stream_sid=stream_sid,
                    chime_kind=chime_kind,
                    mark_name=f"{resolution.outcome}:{bound_incident_id}",
                )
                continue

            if event == "mark":
                mark_obj = msg.get("mark") or {}
                mark_name = (
                    str(mark_obj.get("name") or "")
                    if isinstance(mark_obj, dict)
                    else ""
                )
                if mark_name:
                    received_marks.append(mark_name)
                if mark_name.startswith(
                    ("remediated:", "escalated:", "deduplicated_noop:")
                ):
                    ws_send_frame(wfile, opcode=0x8, payload=struct.pack("!H", 1000))
                    break
                continue

            if event == "stop":
                self.store.append_audit_log(
                    incident_id=bound_incident_id or "unknown",
                    call_sid=call_sid,
                    endpoint="/voice/stream",
                    input_mode="ws_stream_stop",
                    raw_input=stream_sid,
                    matched_intent="end_stream",
                    signature_status=sig_status,
                    outcome="stream_stopped",
                    detail={
                        "stream_sid": stream_sid,
                        "media_packets": media_packets,
                        "media_bytes": media_bytes,
                        "vad_speech_frames": vad_speech_frames,
                        "max_rms": round(max_rms, 1),
                        "marks_acked": received_marks,
                    },
                )
                ws_send_frame(wfile, opcode=0x8, payload=struct.pack("!H", 1000))
                break


def render_judge_console_html() -> str:
    """Render the zero-dependency single-page SRE Ops Incident & Judge Console."""
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Voice AI On-Call Incident Responder — Ops Console</title>
  <style>
    :root {
      --bg: #0b1020;
      --panel: #131a2e;
      --border: #25304d;
      --text: #e6ecf8;
      --muted: #93a1be;
      --accent: #38bdf8;
      --ok: #34d399;
      --warn: #fbbf24;
      --danger: #f87171;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    .wrap { max-width: 1120px; margin: 0 auto; padding: 20px 16px 40px; }
    header {
      display: flex; flex-wrap: wrap; justify-content: space-between;
      align-items: flex-start; gap: 12px; margin-bottom: 20px;
      border-bottom: 1px solid var(--border); padding-bottom: 14px;
    }
    h1 { margin: 0; font-size: 1.35rem; letter-spacing: -0.01em; }
    .sub { color: var(--muted); font-size: 0.9rem; margin-top: 4px; }
    .badges { display: flex; flex-wrap: wrap; gap: 8px; }
    .badge {
      background: #18223d; border: 1px solid var(--border); border-radius: 999px;
      padding: 4px 10px; font-size: 0.78rem; font-family: var(--mono);
    }
    .grid {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
      gap: 16px; margin-bottom: 16px;
    }
    .card {
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 10px; padding: 16px;
    }
    .card h2 {
      margin: 0 0 12px; font-size: 1rem; color: var(--accent);
      display: flex; justify-content: space-between; align-items: center;
    }
    .kv { display: grid; grid-template-columns: 128px 1fr; gap: 6px 10px; font-size: 0.88rem; }
    .k { color: var(--muted); }
    .v { font-family: var(--mono); word-break: break-word; }
    .pill {
      display: inline-block; padding: 2px 8px; border-radius: 999px;
      font-size: 0.75rem; font-weight: 600; font-family: var(--mono);
    }
    .pill-remediated { background: rgba(52,211,153,0.16); color: var(--ok); }
    .pill-escalated { background: rgba(251,191,36,0.16); color: var(--warn); }
    .pill-alert { background: rgba(248,113,113,0.18); color: var(--danger); }
    label { display: block; font-size: 0.82rem; color: var(--muted); margin: 10px 0 4px; }
    input, select {
      width: 100%; padding: 8px 10px; border-radius: 6px;
      border: 1px solid var(--border); background: #0d1426; color: var(--text);
      font-size: 0.9rem;
    }
    .row { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 12px; }
    button {
      cursor: pointer; border: 0; border-radius: 6px; padding: 9px 14px;
      font-weight: 600; font-size: 0.88rem;
    }
    .btn-primary { background: var(--accent); color: #04121f; }
    .btn-secondary { background: #233052; color: var(--text); }
    .status-msg {
      margin-top: 10px; padding: 8px 10px; border-radius: 6px;
      font-size: 0.82rem; font-family: var(--mono); background: #0d1426;
      border: 1px solid var(--border); min-height: 36px; white-space: pre-wrap;
    }
    table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
    th, td {
      text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--border);
      vertical-align: top;
    }
    th { color: var(--muted); font-weight: 600; }
    td.mono { font-family: var(--mono); }
    .table-wrap { overflow-x: auto; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Voice AI On-Call Incident Responder</h1>
        <div class="sub">Twilio Media Streams &amp; ConversationRelay · HMAC-SHA1 Verified · Idempotent SQLite Self-Healing</div>
      </div>
      <div class="badges">
        <span class="badge" id="badge-mode">mode: --</span>
        <span class="badge" id="badge-dialin">dial-in: --</span>
        <span class="badge" id="badge-sig">sig: --</span>
        <span class="badge" id="badge-counts">incidents: 0</span>
      </div>
    </header>

    <div class="grid">
      <section class="card">
        <h2>
          <span>Active P0 Incident &amp; Root Cause</span>
          <span class="pill pill-alert" id="active-status">IDLE</span>
        </h2>
        <div class="kv">
          <div class="k">Incident ID</div><div class="v" id="inc-id">—</div>
          <div class="k">Service</div><div class="v" id="inc-service">—</div>
          <div class="k">Root Cause</div><div class="v" id="inc-cause">No active incident yet. Trigger a dry-run simulation or live call.</div>
          <div class="k">Blast Radius</div><div class="v" id="inc-radius">—</div>
          <div class="k">Metrics</div><div class="v" id="inc-metrics">—</div>
          <div class="k">Safe Runbook</div><div class="v" id="inc-action">—</div>
          <div class="k">Remediation</div><div class="v" id="inc-remediation">—</div>
        </div>
        <div class="row">
          <button class="btn-secondary" id="btn-sim">Simulate P0 Alert (Dry-Run)</button>
          <button class="btn-secondary" id="btn-refresh">Refresh Now</button>
        </div>
        <div class="status-msg" id="sim-status">Ready. Polling /api/incidents every 2.5s.</div>
      </section>

      <section class="card">
        <h2>
          <span>Live Judge / Demo Outbound Call</span>
          <span class="badge" id="badge-ws">ws: --</span>
        </h2>
        <form id="trigger-form">
          <label for="f-scenario">P0 Incident Scenario</label>
          <select id="f-scenario">
            <option value="sub2api_upstream_5xx">sub2api_upstream_5xx (API Gateway 5xx Surge)</option>
            <option value="k8s_node_oom_dstate">k8s_node_oom_dstate (Kubernetes OOM / D-State)</option>
            <option value="disk_full">disk_full (Node Disk &amp; WAL Saturation)</option>
          </select>

          <label for="f-mode">Twilio Voice Streaming Mode</label>
          <select id="f-mode">
            <option value="stream">Media Streams (/voice/stream · Free Trial Ready)</option>
            <option value="relay">ConversationRelay (/voice/relay · Upgraded Account)</option>
            <option value="gather">TwiML Gather (/voice/action · Fallback)</option>
          </select>

          <label for="f-to">Destination E.164 Phone (blank uses server default)</label>
          <input id="f-to" type="text" placeholder="+15550109999" autocomplete="off" />

          <label for="f-passcode">Demo Passcode (DEMO_PASSCODE)</label>
          <input id="f-passcode" type="password" placeholder="Enter DEMO_PASSCODE" required autocomplete="off" />

          <div class="row">
            <button class="btn-primary" type="submit">Trigger Live Twilio Call</button>
          </div>
        </form>
        <div class="status-msg" id="call-status">Passcode and cooldown protection enforced on POST /api/trigger-call.</div>
      </section>
    </div>

    <section class="card">
      <h2>
        <span>SQLite Remediation &amp; Voice Audit Trail</span>
        <span class="badge" id="badge-runbooks">runbooks: 0</span>
      </h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Time (UTC)</th>
              <th>Incident</th>
              <th>Endpoint</th>
              <th>Input</th>
              <th>Intent</th>
              <th>Signature</th>
              <th>Outcome</th>
            </tr>
          </thead>
          <tbody id="audit-body">
            <tr><td colspan="7" class="mono">Waiting for telemetry...</td></tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>

  <script>
    function setText(id, val) {
      const el = document.getElementById(id);
      if (el) el.textContent = val;
    }

    function statusPillClass(status) {
      if (status === "remediated") return "pill pill-remediated";
      if (status === "escalated") return "pill pill-escalated";
      return "pill pill-alert";
    }

    async function refreshState() {
      try {
        const res = await fetch("/api/incidents", { cache: "no-store" });
        if (!res.ok) return;
        const data = await res.json();
        setText("badge-mode", "mode: " + (data.voice_mode || "relay"));
        setText("badge-dialin", "dial-in: " + (data.dial_in_number || "unprovisioned"));
        setText("badge-sig", "sig: " + (data.signature_enforced ? "HMAC-SHA1" : "open"));
        const c = data.counts || {};
        setText("badge-counts", "incidents: " + (c.incidents || 0));
        setText("badge-runbooks", "runbooks: " + (c.runbook_executions || 0));
        setText("badge-ws", (data.voice_mode === "stream" ? data.stream_ws_url : data.relay_ws_url) || "ws");

        const inc = data.active_incident;
        const pill = document.getElementById("active-status");
        if (inc) {
          pill.className = statusPillClass(inc.status);
          pill.textContent = (inc.status || "OPEN").toUpperCase();
          setText("inc-id", inc.id + " (" + (inc.call_mode || "-") + ")");
          setText("inc-service", inc.severity + " · " + inc.service);
          const diag = inc.diagnosis || {};
          setText("inc-cause", diag.root_cause || "—");
          setText("inc-radius", diag.blast_radius || "—");
          setText("inc-metrics", diag.metrics_summary || "—");
          setText("inc-action", (diag.action_code || "—") + ": " + (diag.recommended_action || ""));
          setText("inc-remediation", inc.remediation ? JSON.stringify(inc.remediation) : "Pending voice confirmation (DTMF 1 / Speech)");
        } else {
          pill.className = "pill pill-alert";
          pill.textContent = "IDLE";
        }

        const tbody = document.getElementById("audit-body");
        const logs = (data.audit_logs || []).slice().reverse().slice(0, 20);
        tbody.textContent = "";
        if (!logs.length) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 7;
          td.className = "mono";
          td.textContent = "No audit events recorded yet.";
          tr.appendChild(td);
          tbody.appendChild(tr);
          return;
        }
        for (const row of logs) {
          const tr = document.createElement("tr");
          const vals = [
            row.created_at || "",
            row.incident_id || "",
            row.endpoint || "",
            row.input_mode + (row.raw_input ? " (" + row.raw_input + ")" : ""),
            row.matched_intent || "",
            row.signature_status || "",
            row.outcome || "",
          ];
          for (const val of vals) {
            const td = document.createElement("td");
            td.className = "mono";
            td.textContent = String(val);
            tr.appendChild(td);
          }
          tbody.appendChild(tr);
        }
      } catch (err) {
        setText("sim-status", "Refresh failed: " + err);
      }
    }

    document.getElementById("btn-refresh").addEventListener("click", refreshState);
    document.getElementById("btn-sim").addEventListener("click", async () => {
      const scenario = document.getElementById("f-scenario").value;
      const serviceMap = {
        sub2api_upstream_5xx: "sub2api-gateway-prod",
        k8s_node_oom_dstate: "k8s-worker-hz-04",
        disk_full: "etcd-node-02",
      };
      setText("sim-status", "Triggering dry-run P0 alert...");
      try {
        const res = await fetch("/alert/trigger", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            service: serviceMap[scenario] || "sub2api-gateway-prod",
            severity: "P0",
            alert_type: scenario,
            metrics: { http_5xx_rate: "38.4%", tp99_ms: 4820 },
          }),
        });
        const data = await res.json();
        setText("sim-status", "HTTP " + res.status + ": incident=" + (data.incident ? data.incident.id : "err"));
        await refreshState();
      } catch (err) {
        setText("sim-status", "Simulation error: " + err);
      }
    });

    document.getElementById("trigger-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      setText("call-status", "Dispatching authenticated call request...");
      const payload = {
        scenario: document.getElementById("f-scenario").value,
        mode: document.getElementById("f-mode").value,
        passcode: document.getElementById("f-passcode").value,
      };
      const toVal = document.getElementById("f-to").value.trim();
      if (toVal) payload.to_number = toVal;
      try {
        const res = await fetch("/api/trigger-call", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        setText("call-status", "HTTP " + res.status + " -> " + JSON.stringify(data));
        await refreshState();
      } catch (err) {
        setText("call-status", "Request failed: " + err);
      }
    });

    refreshState();
    setInterval(refreshState, 2500);
  </script>
</body>
</html>
"""


def create_http_server(
    app: VoiceOncallApp, host: str = "127.0.0.1", port: int = 8088
) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer bound to the given VoiceOncallApp."""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path in ("/voice/relay", "/voice/stream"):
                self._handle_websocket_upgrade(parsed.path)
                return
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def _handle_websocket_upgrade(self, endpoint_path: str) -> None:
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
                    endpoint=endpoint_path,
                    input_mode="ws_handshake",
                    raw_input="",
                    matched_intent="connect_stream"
                    if endpoint_path == "/voice/stream"
                    else "connect_relay",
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
            if endpoint_path == "/voice/stream":
                app.handle_stream_websocket(
                    self.rfile, self.wfile, sig_status=sig_status
                )
            else:
                app.handle_relay_websocket(
                    self.rfile, self.wfile, sig_status=sig_status
                )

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
    parser.add_argument("--check-twilio", action="store_true", help="Run read-only Twilio REST readiness check and exit.")
    parser.add_argument("--provision-number", action="store_true", help="Reuse or provision 1 US voice+SMS Twilio number and save to secrets file.")
    parser.add_argument("--configure-webhook", metavar="HTTPS_BASE_URL", help="Set VoiceUrl=<HTTPS_BASE_URL>/voice/incoming on TWILIO_FROM_NUMBER.")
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

    auto_load_env(secrets_path=DEFAULT_SECRETS_FILE, local_env_path=DEFAULT_LOCAL_ENV_FILE)

    account_sid = os.environ.get("TWILIO_ACCOUNT_SID", "")
    auth_token = os.environ.get("TWILIO_AUTH_TOKEN", "")
    from_number = os.environ.get("TWILIO_FROM_NUMBER", "")
    api_base_url = os.environ.get("TWILIO_API_BASE_URL", DEFAULT_TWILIO_API_BASE_URL)
    test_to_number = os.environ.get("ONCALL_TEST_TO_NUMBER", "")

    if args.check_twilio or args.provision_number or args.configure_webhook:
        client = TwilioRestClient(
            account_sid=account_sid,
            auth_token=auth_token,
            api_base_url=api_base_url,
        )
        if args.check_twilio:
            report = client.check_readiness(
                configured_from_number=from_number,
                has_test_to_number=bool(test_to_number.strip()),
            )
            print(client.format_readiness_report(report))
            return 0 if report["ok"] else 1

        if args.provision_number:
            res = client.provision_number(
                configured_from_number=from_number,
                secrets_path=DEFAULT_SECRETS_FILE,
            )
            safe_out = {k: v for k, v in res.items() if k != "phone_number"}
            print(json.dumps(safe_out, indent=2))
            if res.get("ok"):
                return 0
            return 2 if res.get("twilio_code") == 21404 else 1

        res = client.configure_webhook(
            from_number=from_number,
            https_base_url=args.configure_webhook,
        )
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    public_base = os.environ.get("PUBLIC_BASE_URL") or f"http://{args.host}:{args.port}"
    dry_run_env = os.environ.get("TWILIO_DRY_RUN", "1").strip().lower()
    dry_run = dry_run_env not in ("0", "false", "no")

    app = VoiceOncallApp(
        db_path=args.db,
        public_base_url=public_base,
        twilio_account_sid=account_sid,
        twilio_auth_token=auth_token,
        twilio_from_number=from_number,
        twilio_api_base_url=api_base_url,
        twilio_dry_run=dry_run,
        openrouter_api_key=os.environ.get("OPENROUTER_API_KEY", ""),
        openrouter_model=os.environ.get("OPENROUTER_MODEL", ""),
        openrouter_base_url=os.environ.get("OPENROUTER_BASE_URL", ""),
        default_voice_mode=os.environ.get("TWILIO_VOICE_MODE", "relay"),
        demo_passcode=os.environ.get("DEMO_PASSCODE", ""),
        default_to_number=test_to_number,
    )
    server = create_http_server(app, host=args.host, port=args.port)
    print(
        f"Voice AI On-Call Server listening on http://{args.host}:{args.port} "
        f"(mode={app.default_voice_mode}, dial_in={format_public_dial_in(app.configured_from_number)}, "
        f"relay_ws={app.build_relay_ws_url()}, stream_ws={app.build_stream_ws_url()}, "
        f"dry_run={app.call_adapter.dry_run})"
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
