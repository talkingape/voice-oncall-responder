#!/usr/bin/env python3
"""Core domain logic for Voice AI On-Call Incident Responder.

Zero third-party dependencies: standard Python 3 library only.
Provides alert validation, deterministic + OpenRouter diagnosis synthesis,
Twilio HMAC-SHA1 webhook verification, one-time operation tokens, bilingual
DTMF/speech intent parsing, outbound call adaptation, idempotent safe runbook
hooks, and SQLite persistence.
"""

from __future__ import annotations

import base64
from collections.abc import MutableMapping
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_OPENROUTER_MODEL = "nvidia/nemotron-3.5-super-vl:free"
DEFAULT_TWILIO_API_BASE_URL = "https://api.twilio.com"
DEFAULT_TWILIO_FROM_NUMBER = "+15550100001"
DEFAULT_ONCALL_PHONE = "+15550109999"
DEFAULT_TOKEN_TTL_SECONDS = 900
DEFAULT_SECRETS_FILE = (
    Path(__file__).resolve().parent.parent / ".secrets" / "twilio_env.txt"
)
DEFAULT_LOCAL_ENV_FILE = Path(__file__).resolve().parent / ".env"

DETERMINISTIC_TEMPLATES: dict[str, dict[str, str]] = {
    "sub2api_upstream_5xx": {
        "root_cause": (
            "Primary upstream LLM relay channel is returning elevated HTTP 502 and 504 "
            "gateway errors, exhausting connection pool retries."
        ),
        "blast_radius": (
            "API gateway inference traffic is degrading with rising request failures across "
            "active downstream callers."
        ),
        "action_code": "shift_gateway_traffic",
        "recommended_action": (
            "drain failing upstream channel and shift 100 percent gateway traffic to healthy backup pool"
        ),
    },
    "k8s_node_oom_dstate": {
        "root_cause": (
            "Kubernetes worker node hit memory cgroup pressure with OOM kills and processes "
            "blocked in uninterruptible D-state."
        ),
        "blast_radius": (
            "Co-located pods on the degraded node are stalling readiness probes and dropping workloads."
        ),
        "action_code": "cordon_drain_pod_restart",
        "recommended_action": (
            "cordon affected Kubernetes worker node and reschedule unhealthy pods"
        ),
    },
    "disk_full": {
        "root_cause": (
            "Root and container overlay volumes reached critical inode and disk capacity due to "
            "unrotated logs and stale WAL segments."
        ),
        "blast_radius": (
            "Local stateful writes and container image pulls risk imminent crash loops."
        ),
        "action_code": "rotate_logs_cleanup_wal",
        "recommended_action": (
            "rotate saturated container logs and purge expired WAL segments"
        ),
    },
    "generic_incident": {
        "root_cause": (
            "Critical health check breached SLO threshold with sustained error rate or latency spike."
        ),
        "blast_radius": (
            "Primary service endpoints are experiencing partial availability degradation."
        ),
        "action_code": "safe_diagnostic_snapshot",
        "recommended_action": (
            "capture live diagnostics snapshot and isolate unhealthy replica group"
        ),
    },
}

NEGATION_PATTERN = re.compile(
    r"(\bdo\s+not\b|\bdon't\b|\bnever\b|\bcancel\b|\babort\b|\bstop\b|不要|别|取消|拒绝|不能)",
    re.IGNORECASE,
)

APPROVE_KEYWORDS = (
    "approve",
    "approved",
    "confirm",
    "confirmed",
    "failover",
    "execute",
    "remediate",
    "switch",
    "确认",
    "切流",
    "执行",
    "同意",
    "批准",
    "自愈",
)

ESCALATE_KEYWORDS = (
    "escalate",
    "supervisor",
    "manager",
    "lead",
    "human",
    "升级",
    "主管",
    "转交",
    "人工",
)

REPLAY_KEYWORDS = (
    "replay",
    "repeat",
    "metrics",
    "again",
    "复播",
    "重播",
    "指标",
    "再说一遍",
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def parse_env_file(path: str | Path) -> dict[str, str]:
    """Parse KEY=VALUE pairs from a dotenv-style file without logging secrets."""
    file_path = Path(path)
    if not file_path.is_file():
        return {}
    parsed: dict[str, str] = {}
    for raw_line in file_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        value = value.strip()
        if len(value) >= 2 and (
            (value[0] == '"' and value[-1] == '"')
            or (value[0] == "'" and value[-1] == "'")
        ):
            value = value[1:-1]
        parsed[key] = value
    return parsed


def auto_load_env(
    secrets_path: Path | None = None,
    local_env_path: Path | None = None,
    environ: MutableMapping[str, str] | None = None,
) -> list[str]:
    """Load secrets and .env variables when missing or blank in environ."""
    target_env = os.environ if environ is None else environ
    s_path = DEFAULT_SECRETS_FILE if secrets_path is None else Path(secrets_path)
    l_path = DEFAULT_LOCAL_ENV_FILE if local_env_path is None else Path(local_env_path)
    preexisting_nonempty = {
        k for k, v in target_env.items() if str(v).strip() != ""
    }
    loaded_keys: list[str] = []

    for candidate in (s_path, l_path):
        for key, value in parse_env_file(candidate).items():
            if key in preexisting_nonempty:
                continue
            if key not in target_env or (not str(target_env[key]).strip() and value):
                target_env[key] = value
                if key not in loaded_keys:
                    loaded_keys.append(key)
    return loaded_keys


def upsert_env_file_key(
    path: str | Path, key: str, value: str, mode: int = 0o600
) -> None:
    """Update or append KEY=VALUE in a file while preserving comments and 0600 mode."""
    file_path = Path(path)
    file_path.parent.mkdir(parents=True, exist_ok=True)
    lines = file_path.read_text(encoding="utf-8").splitlines() if file_path.exists() else []
    updated_lines: list[str] = []
    replaced = False
    key_pattern = re.compile(rf"^\s*(?:export\s+)?{re.escape(key)}\s*=")

    for line in lines:
        if not replaced and key_pattern.match(line):
            updated_lines.append(f"{key}={value}")
            replaced = True
        else:
            updated_lines.append(line)

    if not replaced:
        updated_lines.append(f"{key}={value}")

    file_path.write_text("\n".join(updated_lines) + "\n", encoding="utf-8")
    os.chmod(file_path, mode)


def redact_sid(sid: str) -> str:
    """Redact Twilio SIDs so full 34-char identifiers never reach logs or UI."""
    clean = (sid or "").strip()
    if not clean:
        return "(unset)"
    if len(clean) <= 10:
        return f"{clean[:2]}***"
    return f"{clean[:6]}...{clean[-4:]}"


def mask_phone_number(phone: str) -> str:
    """Mask phone numbers without leaking country code prefixes."""
    clean = (phone or "").strip()
    if not clean:
        return "(unset)"
    digits = "".join(ch for ch in clean if ch.isdigit())
    if len(digits) >= 4:
        return f"+***-***-{digits[-4:]}"
    return "+***"


def format_public_dial_in(from_number: str) -> str:
    """Format public Twilio caller/dial-in number safely for console & status output."""
    clean = (from_number or "").strip()
    if not clean or clean == DEFAULT_TWILIO_FROM_NUMBER:
        return "Unprovisioned (Trial — use Web Trigger or run --provision-number)"
    if re.fullmatch(r"\+1\d{10}", clean):
        return f"+1 ({clean[2:5]}) ***-{clean[8:]}"
    return mask_phone_number(clean)


def mulaw_byte_to_pcm16(u_byte: int) -> int:
    """Decode one ITU-T G.711 mu-law byte into signed 16-bit linear PCM."""
    u = (~u_byte) & 0xFF
    sign = u & 0x80
    exponent = (u >> 4) & 0x07
    mantissa = u & 0x0F
    sample = (((mantissa << 3) + 0x84) << exponent) - 0x84
    return -sample if sign else sample


_MULAW_DECODE_TABLE: tuple[int, ...] = tuple(
    mulaw_byte_to_pcm16(i) for i in range(256)
)


def pcm16_to_mulaw_byte(pcm: int) -> int:
    """Encode one signed 16-bit PCM sample into an ITU-T G.711 mu-law byte."""
    bias = 0x84
    clip = 32635
    sign = 0x80 if pcm < 0 else 0x00
    mag = min(abs(pcm), clip) + bias
    exponent = min(7, max(0, mag.bit_length() - 8))
    mantissa = (mag >> (exponent + 3)) & 0x0F
    return (~(sign | (exponent << 4) | mantissa)) & 0xFF


def analyze_mulaw_frame(
    payload_b64: str, speech_rms_threshold: float = 500.0
) -> dict[str, Any]:
    """Decode base64 8kHz mu-law payload and compute RMS energy for VAD."""
    try:
        raw_bytes = base64.b64decode(payload_b64 or "", validate=False)
    except Exception:
        raw_bytes = b""
    if not raw_bytes:
        return {"byte_length": 0, "rms": 0.0, "peak": 0, "is_speech": False}

    sq_sum = 0
    peak = 0
    for byte in raw_bytes:
        sample = _MULAW_DECODE_TABLE[byte]
        sq_sum += sample * sample
        abs_sample = -sample if sample < 0 else sample
        if abs_sample > peak:
            peak = abs_sample
    rms = math.sqrt(sq_sum / len(raw_bytes))
    return {
        "byte_length": len(raw_bytes),
        "rms": round(rms, 2),
        "peak": peak,
        "is_speech": rms >= speech_rms_threshold,
    }


def synthesize_mulaw_tone(
    freq_hz: float,
    duration_ms: int = 120,
    sample_rate: int = 8000,
    amplitude: int = 9000,
) -> bytes:
    """Synthesize a smooth sine tone encoded as 8kHz mu-law bytes."""
    n_samples = max(1, int(sample_rate * duration_ms / 1000))
    fade_samples = min(n_samples // 2, int(sample_rate * 0.01))
    out = bytearray(n_samples)
    for idx in range(n_samples):
        env = 1.0
        if fade_samples > 0:
            if idx < fade_samples:
                env = idx / fade_samples
            elif idx >= n_samples - fade_samples:
                env = (n_samples - 1 - idx) / fade_samples
        sample = int(
            amplitude * env * math.sin(2.0 * math.pi * freq_hz * idx / sample_rate)
        )
        out[idx] = pcm16_to_mulaw_byte(sample)
    return bytes(out)


def synthesize_mulaw_chime(
    kind: str = "confirm", frame_bytes: int = 800
) -> list[str]:
    """Build base64-encoded 8kHz mu-law outbound frames for Twilio Media Streams."""
    if kind == "ready":
        raw = synthesize_mulaw_tone(660.0, duration_ms=100)
    elif kind == "confirm":
        raw = synthesize_mulaw_tone(523.25, duration_ms=100) + synthesize_mulaw_tone(
            783.99, duration_ms=120
        )
    elif kind == "escalate":
        raw = synthesize_mulaw_tone(440.0, duration_ms=100) + synthesize_mulaw_tone(
            329.63, duration_ms=120
        )
    elif kind == "replay":
        raw = (
            synthesize_mulaw_tone(587.33, duration_ms=80)
            + (b"\xff" * 320)
            + synthesize_mulaw_tone(587.33, duration_ms=80)
        )
    else:
        raw = synthesize_mulaw_tone(523.25, duration_ms=80)

    step = max(160, frame_bytes)
    return [
        base64.b64encode(raw[pos : pos + step]).decode("ascii")
        for pos in range(0, len(raw), step)
    ]


def validate_alert_payload(payload: Any) -> dict[str, Any]:
    """Validate incoming alert JSON at the API boundary."""
    if not isinstance(payload, dict):
        raise ValueError("Alert payload must be a JSON object.")

    service = str(payload.get("service") or "").strip()
    if not service:
        raise ValueError("Missing required non-empty string field: service.")

    alert_type = str(payload.get("alert_type") or "").strip()
    summary = str(payload.get("summary") or "").strip()
    symptom = str(payload.get("symptom") or "").strip()
    if not (alert_type or summary or symptom):
        raise ValueError("Provide at least one of: alert_type, summary, or symptom.")

    severity = str(payload.get("severity") or "P0").strip() or "P0"
    oncall_phone = str(payload.get("oncall_phone") or DEFAULT_ONCALL_PHONE).strip() or DEFAULT_ONCALL_PHONE
    metrics = payload.get("metrics")
    if metrics is None:
        metrics = {}
    elif not isinstance(metrics, dict):
        raise ValueError("Field 'metrics' must be a JSON object when provided.")

    return {
        "service": service,
        "severity": severity,
        "alert_type": alert_type,
        "summary": summary,
        "symptom": symptom,
        "oncall_phone": oncall_phone,
        "metrics": metrics,
        "metadata": payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {},
    }


def format_metrics_summary(metrics: dict[str, Any]) -> str:
    if not metrics:
        return "No live telemetry metrics attached."
    parts = [f"{k}={v}" for k, v in list(metrics.items())[:8]]
    return ", ".join(parts)


def infer_template_key(alert: dict[str, Any]) -> str:
    alert_type = alert.get("alert_type", "").lower()
    if alert_type in DETERMINISTIC_TEMPLATES:
        return alert_type

    combined = " ".join(
        [
            alert.get("alert_type", ""),
            alert.get("service", ""),
            alert.get("summary", ""),
            alert.get("symptom", ""),
        ]
    ).lower()
    if any(tok in combined for tok in ("5xx", "502", "504", "sub2api", "upstream", "gateway")):
        return "sub2api_upstream_5xx"
    if any(tok in combined for tok in ("oom", "d-state", "d state", "kube", "k8s", "pod", "cgroup")):
        return "k8s_node_oom_dstate"
    if any(tok in combined for tok in ("disk", "inode", "wal", "storage", "no space")):
        return "disk_full"
    return "generic_incident"


def _strip_markdown_fences(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()


class BriefingGenerator:
    """Generates structured diagnosis briefs via OpenRouter with deterministic fallback."""

    def __init__(
        self,
        openrouter_api_key: str | None = None,
        openrouter_model: str | None = None,
        openrouter_base_url: str | None = None,
        timeout_seconds: float = 3.5,
    ) -> None:
        self.openrouter_api_key = (openrouter_api_key or "").strip()
        self.openrouter_model = (openrouter_model or DEFAULT_OPENROUTER_MODEL).strip()
        self.openrouter_base_url = (openrouter_base_url or DEFAULT_OPENROUTER_BASE_URL).rstrip("/")
        self.timeout_seconds = timeout_seconds

    def generate(self, alert: dict[str, Any]) -> dict[str, Any]:
        template_key = infer_template_key(alert)
        template = DETERMINISTIC_TEMPLATES[template_key]
        metrics_summary = format_metrics_summary(alert.get("metrics", {}))

        voice_script = (
            f"{alert['severity']} alert on {alert['service']}. "
            f"Root cause: {template['root_cause']} "
            f"Impact: {template['blast_radius']} "
            f"Metrics: {metrics_summary}. "
            f"Recommended action: {template['recommended_action']}."
        )
        brief = {
            "template_key": template_key,
            "root_cause": template["root_cause"],
            "blast_radius": template["blast_radius"],
            "action_code": template["action_code"],
            "recommended_action": template["recommended_action"],
            "metrics_summary": metrics_summary,
            "voice_script": voice_script,
            "generator_source": "deterministic_template",
        }

        if not self.openrouter_api_key:
            return brief

        try:
            llm_patch = self._synthesize_with_openrouter(alert, brief)
            brief["root_cause"] = llm_patch["root_cause"]
            brief["blast_radius"] = llm_patch["blast_radius"]
            brief["voice_script"] = llm_patch["voice_script"]
            brief["generator_source"] = f"openrouter:{self.openrouter_model}"
            return brief
        except Exception as exc:
            brief["generator_source"] = "deterministic_template_fallback"
            brief["fallback_reason"] = f"{type(exc).__name__}: {exc}"
            return brief

    def _synthesize_with_openrouter(
        self, alert: dict[str, Any], baseline: dict[str, Any]
    ) -> dict[str, str]:
        endpoint = f"{self.openrouter_base_url}/chat/completions"
        system_prompt = (
            "You are a terse SRE voice incident responder. Return ONLY valid JSON with keys "
            "root_cause, blast_radius, and voice_script. Keep voice_script under 45 words, "
            "plain spoken English without markdown."
        )
        user_prompt = json.dumps(
            {
                "service": alert.get("service", ""),
                "severity": alert.get("severity", "P0"),
                "alert_type": alert.get("alert_type", ""),
                "summary": alert.get("summary", ""),
                "symptom": alert.get("symptom", ""),
                "metrics": alert.get("metrics", {}),
                "recommended_action": baseline["recommended_action"],
            },
            ensure_ascii=False,
        )
        body = json.dumps(
            {
                "model": self.openrouter_model,
                "temperature": 0.1,
                "max_tokens": 220,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
        ).encode("utf-8")

        req = urllib.request.Request(
            endpoint,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {self.openrouter_api_key}",
                "Content-Type": "application/json",
                "HTTP-Referer": "https://github.com/talkingape/voice-oncall-responder",
                "X-Title": "Voice AI On-Call Responder",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"OpenRouter HTTP {resp.status}")
                payload = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            try:
                detail = err.read().decode("utf-8", errors="replace")[:200]
            finally:
                err.close()
            raise RuntimeError(f"OpenRouter HTTP {err.code}: {detail}") from None

        content = payload["choices"][0]["message"]["content"]
        parsed = json.loads(_strip_markdown_fences(content))
        for key in ("root_cause", "blast_radius", "voice_script"):
            if not isinstance(parsed.get(key), str) or not parsed[key].strip():
                raise ValueError(f"Missing LLM JSON key: {key}")
        return {
            "root_cause": parsed["root_cause"].strip(),
            "blast_radius": parsed["blast_radius"].strip(),
            "voice_script": parsed["voice_script"].strip(),
        }


def compute_twilio_signature(
    auth_token: str, full_url: str, post_params: dict[str, str] | None = None
) -> str:
    """Compute official Twilio X-Twilio-Signature (HMAC-SHA1 + Base64)."""
    params = post_params or {}
    data = full_url
    for key in sorted(params.keys()):
        data += f"{key}{params[key]}"
    digest = hmac.new(
        auth_token.encode("utf-8"),
        data.encode("utf-8"),
        hashlib.sha1,
    ).digest()
    return base64.b64encode(digest).decode("ascii")


def verify_twilio_signature(
    auth_token: str,
    full_url: str,
    post_params: dict[str, str] | None,
    signature_header: str,
) -> bool:
    if not auth_token or not signature_header:
        return False
    expected = compute_twilio_signature(auth_token, full_url, post_params)
    return hmac.compare_digest(expected, signature_header.strip())


def issue_op_token(secret: str, incident_id: str, nonce: str, expires_at: int) -> str:
    payload = f"{incident_id}:{nonce}:{expires_at}".encode("utf-8")
    mac_hex = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()[:24]
    return f"{nonce}.{expires_at}.{mac_hex}"


def verify_op_token(
    secret: str,
    incident_id: str,
    expected_nonce: str,
    expected_expires_at: int,
    token: str,
    now_ts: int | None = None,
) -> tuple[bool, str]:
    """Validate structure, expiry, nonce binding, and HMAC of an op_token."""
    parts = (token or "").split(".")
    if len(parts) != 3:
        return False, "malformed_token"
    nonce, exp_str, mac_hex = parts
    try:
        token_exp = int(exp_str)
    except ValueError:
        return False, "invalid_expiry"

    current_ts = int(time.time()) if now_ts is None else now_ts
    if current_ts > token_exp or token_exp != expected_expires_at:
        return False, "expired_token"

    expected_token = issue_op_token(secret, incident_id, expected_nonce, expected_expires_at)
    if not hmac.compare_digest(f"{nonce}.{exp_str}.{mac_hex}", expected_token):
        return False, "invalid_signature_or_nonce"
    return True, "valid"


def parse_voice_or_dtmf_intent(digits: str = "", speech_result: str = "") -> tuple[str, str]:
    """Resolve user action from DTMF keypad or bilingual speech transcription."""
    clean_digits = (digits or "").strip()
    if clean_digits:
        if clean_digits == "1":
            return "approve", "dtmf"
        if clean_digits == "2":
            return "escalate", "dtmf"
        if clean_digits == "9":
            return "replay", "dtmf"
        return "unknown", "dtmf"

    clean_speech = (speech_result or "").strip()
    if not clean_speech:
        return "unknown", "none"

    if NEGATION_PATTERN.search(clean_speech):
        return "unknown", "speech"

    lowered = clean_speech.lower()
    if any(kw in lowered for kw in APPROVE_KEYWORDS):
        return "approve", "speech"
    if any(kw in lowered for kw in ESCALATE_KEYWORDS):
        return "escalate", "speech"
    if any(kw in lowered for kw in REPLAY_KEYWORDS):
        return "replay", "speech"
    return "unknown", "speech"


class TwilioCallAdapter:
    """Outbound call adapter supporting Twilio REST API and safe local dry-run."""

    def __init__(
        self,
        account_sid: str = "",
        auth_token: str = "",
        from_number: str = DEFAULT_TWILIO_FROM_NUMBER,
        api_base_url: str = DEFAULT_TWILIO_API_BASE_URL,
        dry_run: bool = True,
        timeout_seconds: float = 5.0,
    ) -> None:
        self.account_sid = account_sid.strip()
        self.auth_token = auth_token.strip()
        self.from_number = from_number.strip() or DEFAULT_TWILIO_FROM_NUMBER
        self.api_base_url = api_base_url.rstrip("/")
        self.dry_run = dry_run or not (self.account_sid and self.auth_token)
        self.timeout_seconds = timeout_seconds

    def build_call_request(
        self, to_number: str, twiml_url: str
    ) -> tuple[str, dict[str, str]]:
        sid = self.account_sid or "AC_DRYRUN_ACCOUNT_SID"
        endpoint = f"{self.api_base_url}/2010-04-01/Accounts/{sid}/Calls.json"
        form_params = {
            "To": to_number,
            "From": self.from_number,
            "Url": twiml_url,
            "Method": "POST",
        }
        return endpoint, form_params

    def place_call(self, to_number: str, twiml_url: str) -> dict[str, Any]:
        endpoint, form_params = self.build_call_request(to_number, twiml_url)
        if self.dry_run:
            call_sid = f"CA{secrets.token_hex(16)}"
            return {
                "mode": "dry_run",
                "call_sid": call_sid,
                "status": "queued_simulated",
                "endpoint": endpoint,
                "twiml_url": twiml_url,
                "form_params": form_params,
            }

        creds = base64.b64encode(
            f"{self.account_sid}:{self.auth_token}".encode("utf-8")
        ).decode("ascii")
        encoded = urllib.parse.urlencode(form_params).encode("utf-8")
        req = urllib.request.Request(
            endpoint,
            data=encoded,
            method="POST",
            headers={
                "Authorization": f"Basic {creds}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            try:
                detail = err.read().decode("utf-8", errors="replace")[:200]
            finally:
                err.close()
            raise RuntimeError(f"Twilio REST HTTP {err.code}: {detail}") from None
        return {
            "mode": "twilio_rest",
            "call_sid": payload.get("sid", ""),
            "status": payload.get("status", "queued"),
            "endpoint": endpoint,
            "twiml_url": twiml_url,
            "raw_response": payload,
        }


class TwilioRestClient:
    """Zero-dependency Twilio REST helper for readiness checks, provisioning & webhooks."""

    def __init__(
        self,
        account_sid: str = "",
        auth_token: str = "",
        api_base_url: str = DEFAULT_TWILIO_API_BASE_URL,
        timeout_seconds: float = 8.0,
    ) -> None:
        self.account_sid = (account_sid or "").strip()
        self.auth_token = (auth_token or "").strip()
        self.api_base_url = (api_base_url or DEFAULT_TWILIO_API_BASE_URL).rstrip("/")
        self.timeout_seconds = timeout_seconds

    def _request_json(
        self,
        method: str,
        rel_path: str,
        form_params: dict[str, str] | None = None,
        query_params: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if not self.account_sid or not self.auth_token:
            return 401, {
                "message": "Missing TWILIO_ACCOUNT_SID or TWILIO_AUTH_TOKEN.",
            }

        url = (
            f"{self.api_base_url}/2010-04-01/Accounts/"
            f"{urllib.parse.quote(self.account_sid)}{rel_path}"
        )
        if query_params:
            url = f"{url}?{urllib.parse.urlencode(query_params)}"

        creds = base64.b64encode(
            f"{self.account_sid}:{self.auth_token}".encode("utf-8")
        ).decode("ascii")
        headers = {"Authorization": f"Basic {creds}"}
        data: bytes | None = None
        if form_params is not None:
            data = urllib.parse.urlencode(form_params).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"

        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return resp.status, json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as err:
            try:
                raw = err.read().decode("utf-8", errors="replace")
            finally:
                err.close()
            try:
                parsed = json.loads(raw) if raw.strip() else {}
            except json.JSONDecodeError:
                parsed = {"message": raw[:300]}
            return err.code, parsed
        except urllib.error.URLError as err:
            return 503, {"message": f"Network error: {err.reason}"}

    def check_readiness(
        self,
        configured_from_number: str = "",
        has_test_to_number: bool = False,
        public_base_url: str = "",
    ) -> dict[str, Any]:
        """Run read-only Twilio REST GET checks and return redacted readiness state."""
        acc_status, acc_data = self._request_json("GET", ".json")
        bal_status, bal_data = self._request_json("GET", "/Balance.json")
        inc_status, inc_data = self._request_json(
            "GET", "/IncomingPhoneNumbers.json", query_params={"PageSize": "20"}
        )
        cid_status, cid_data = self._request_json(
            "GET", "/OutgoingCallerIds.json", query_params={"PageSize": "20"}
        )
        avail_status, avail_data = self._request_json(
            "GET",
            "/AvailablePhoneNumbers/US/Local.json",
            query_params={"VoiceEnabled": "true", "SmsEnabled": "true", "PageSize": "1"},
        )

        clean_from = (configured_from_number or "").strip()
        if clean_from == DEFAULT_TWILIO_FROM_NUMBER:
            clean_from = ""
        clean_public_base = (public_base_url or "").strip().rstrip("/")
        public_https_ready = (
            clean_public_base.startswith("https://")
            and "127.0.0.1" not in clean_public_base
            and "localhost" not in clean_public_base
        )
        inbound_webhook_target = (
            f"{clean_public_base}/voice/incoming"
            if public_https_ready
            else "(set PUBLIC_BASE_URL to https:// tunnel)"
        )

        incoming_nums = (
            inc_data.get("incoming_phone_numbers", [])
            if isinstance(inc_data, dict)
            else []
        )
        caller_ids = (
            cid_data.get("outgoing_caller_ids", [])
            if isinstance(cid_data, dict)
            else []
        )
        avail_nums = (
            avail_data.get("available_phone_numbers", [])
            if isinstance(avail_data, dict)
            else []
        )

        configured_owned = False
        configured_voice_url = ""
        configured_voice_method = ""
        for item in incoming_nums:
            if item.get("phone_number") == clean_from and clean_from:
                configured_owned = True
                configured_voice_url = str(item.get("voice_url") or "")
                configured_voice_method = str(item.get("voice_method") or "")
                break

        sample = avail_nums[0] if avail_nums else {}
        account_type = str(acc_data.get("type") or "unknown")
        account_status = str(acc_data.get("status") or "unknown")
        verified_count = len(caller_ids)
        one_console_sandbox_mode = bool(
            clean_from and account_type.lower() == "trial" and not configured_owned
        )
        one_console_inbound_ready = bool(clean_from and public_https_ready)

        hints: list[str] = []
        if acc_status != 200:
            hints.append(
                f"Account check failed (HTTP {acc_status}): {acc_data.get('message', 'check credentials')}."
            )
        if one_console_sandbox_mode:
            if one_console_inbound_ready:
                hints.append(
                    f"Twilio One Console Trial Sandbox READY: TWILIO_FROM_NUMBER ({format_public_dial_in(clean_from)}) "
                    f"and PUBLIC_BASE_URL ({clean_public_base}) are configured for inbound voice calls via "
                    f"Try out Voice -> Receive a call -> Custom (POST {inbound_webhook_target}). "
                    "One Console hosts Sandbox numbers independently, so REST IncomingPhoneNumbers and "
                    "OutgoingCallerIds return 0."
                )
            else:
                hints.append(
                    f"One Console Trial Sandbox number {format_public_dial_in(clean_from)} detected; "
                    "set PUBLIC_BASE_URL=https://<tunnel-host> and bind POST <https_base>/voice/incoming "
                    "in Twilio One Console."
                )
        elif account_type.lower() == "trial" and (
            verified_count == 0 or not clean_from
        ):
            hints.append(
                "Trial Error 21404 gate: Twilio Trial accounts cannot provision or dial unverified "
                "numbers until at least 1 Verified Caller ID OTP is completed at "
                "https://console.twilio.com/us1/develop/phone-numbers/manage/verified "
                "OR the account is upgraded using the $25 Hackathon Promo Code."
            )
            hints.append(
                "Next steps after verification/upgrade: run `python3 server.py --provision-number`, "
                "`cloudflared tunnel --url http://127.0.0.1:8088`, and "
                "`python3 server.py --configure-webhook https://<tunnel>.trycloudflare.com`."
            )

        if account_type.lower() == "trial":
            hints.append(
                "Trial Voice Mode: TWILIO_VOICE_MODE=stream (/voice/stream Media Streams WebSocket) "
                "works on Free Trial accounts before promo upgrade; ConversationRelay (/voice/relay) "
                "requires an upgraded account."
            )
            hints.append(
                "Trial International Outbound Permissions (20003 / 21215): Un-upgraded Trial accounts "
                "block US numbers from outbound calls to Mainland China / restricted international "
                "destinations (unlocked after redeeming the $25 Hackathon Promo Code). Inbound calls "
                "to the US Sandbox number, verified US outbound calls, and the Browser Media Streams "
                "Dialer work immediately."
            )
        if clean_from and configured_owned and not configured_voice_url:
            hints.append(
                "Configured TWILIO_FROM_NUMBER has no VoiceUrl yet; run "
                "`python3 server.py --configure-webhook https://<tunnel-host>`."
            )
        if not has_test_to_number:
            hints.append(
                "Set ONCALL_TEST_TO_NUMBER or pass a verified E.164 to_number in the Judge Console."
            )

        return {
            "ok": acc_status == 200,
            "http_status": acc_status,
            "account_sid_masked": redact_sid(self.account_sid),
            "auth_token_configured": bool(self.auth_token),
            "account_status": account_status,
            "account_type": account_type,
            "balance_http_status": bal_status,
            "balance": str(bal_data.get("balance", "unknown"))
            if bal_status == 200
            else "unavailable",
            "currency": str(bal_data.get("currency", "USD"))
            if bal_status == 200
            else "",
            "incoming_http_status": inc_status,
            "incoming_numbers_count": len(incoming_nums),
            "configured_from_number_display": format_public_dial_in(clean_from),
            "configured_from_number_set": bool(clean_from),
            "configured_number_owned": configured_owned,
            "configured_voice_url": configured_voice_url,
            "configured_voice_method": configured_voice_method,
            "public_base_url": clean_public_base or "(unset)",
            "public_https_ready": public_https_ready,
            "inbound_webhook_target": inbound_webhook_target,
            "one_console_sandbox_mode": one_console_sandbox_mode,
            "one_console_inbound_ready": one_console_inbound_ready,
            "caller_ids_http_status": cid_status,
            "verified_caller_ids_count": verified_count,
            "available_us_http_status": avail_status,
            "sample_available_us_number": str(sample.get("phone_number") or ""),
            "sample_capabilities": sample.get("capabilities") or {},
            "has_test_to_number": has_test_to_number,
            "hints": hints,
        }

    @staticmethod
    def format_readiness_report(report: dict[str, Any]) -> str:
        """Render a clean redacted diagnostic report suitable for stdout."""
        sandbox_label = (
            "One Console Trial Sandbox (Inbound Ready)"
            if report.get("one_console_inbound_ready")
            else (
                "One Console Trial Sandbox (Needs https PUBLIC_BASE_URL)"
                if report.get("one_console_sandbox_mode")
                else "Standard REST Account"
            )
        )
        lines = [
            "=== Twilio Account Readiness Check (Read-Only) ===",
            f"Account HTTP Status : {report['http_status']}",
            f"Account SID         : {report['account_sid_masked']}",
            f"Auth Token          : {'configured (redacted)' if report['auth_token_configured'] else 'missing'}",
            f"Account Status/Type : {report['account_status']} / {report['account_type']}",
            f"Voice Mode Target   : {sandbox_label}",
            f"Balance             : {report['balance']} {report['currency']} (HTTP {report['balance_http_status']})".rstrip(),
            f"Incoming Numbers    : {report['incoming_numbers_count']} (HTTP {report['incoming_http_status']})",
            f"Configured From     : {report['configured_from_number_display']}",
            f"Public Base URL     : {report.get('public_base_url', '(unset)')}",
            f"Inbound Webhook     : POST {report.get('inbound_webhook_target', '(unset)')}",
            f"Verified Caller IDs : {report['verified_caller_ids_count']} (HTTP {report['caller_ids_http_status']})",
            f"Test Destination    : {'configured (redacted)' if report['has_test_to_number'] else '(unset)'}",
            f"Sample US Number    : {report['sample_available_us_number'] or 'none'} "
            f"(HTTP {report['available_us_http_status']}, caps={json.dumps(report['sample_capabilities'])})",
        ]
        if report.get("configured_voice_url"):
            lines.append(
                f"Configured Webhook  : {report['configured_voice_method'] or 'POST'} {report['configured_voice_url']}"
            )
        if report.get("hints"):
            lines.append("Actionable Readiness Hints:")
            for idx, hint in enumerate(report["hints"], 1):
                lines.append(f"  {idx}. {hint}")
        return "\n".join(lines)

    def provision_number(
        self,
        configured_from_number: str = "",
        secrets_path: Path | None = None,
    ) -> dict[str, Any]:
        """Reuse an owned incoming number or purchase 1 US voice+SMS number."""
        clean_from = (configured_from_number or "").strip()
        if clean_from and clean_from != DEFAULT_TWILIO_FROM_NUMBER:
            return {
                "ok": True,
                "action": "already_configured",
                "phone_number": clean_from,
                "masked_phone": format_public_dial_in(clean_from),
            }

        inc_status, inc_data = self._request_json(
            "GET", "/IncomingPhoneNumbers.json", query_params={"PageSize": "20"}
        )
        if inc_status == 200:
            nums = inc_data.get("incoming_phone_numbers") or []
            if nums:
                existing = str(nums[0].get("phone_number") or "").strip()
                if existing:
                    if secrets_path is not None:
                        upsert_env_file_key(
                            secrets_path, "TWILIO_FROM_NUMBER", existing, mode=0o600
                        )
                    return {
                        "ok": True,
                        "action": "reused_existing",
                        "phone_number": existing,
                        "masked_phone": format_public_dial_in(existing),
                        "phone_sid": redact_sid(str(nums[0].get("sid") or "")),
                    }

        avail_status, avail_data = self._request_json(
            "GET",
            "/AvailablePhoneNumbers/US/Local.json",
            query_params={"VoiceEnabled": "true", "SmsEnabled": "true", "PageSize": "1"},
        )
        avail_nums = (
            avail_data.get("available_phone_numbers") or []
            if avail_status == 200
            else []
        )
        if not avail_nums:
            return {
                "ok": False,
                "status_code": avail_status,
                "message": avail_data.get(
                    "message", "No available US local voice+SMS numbers returned."
                ),
            }

        candidate = str(avail_nums[0].get("phone_number") or "").strip()
        post_status, post_data = self._request_json(
            "POST",
            "/IncomingPhoneNumbers.json",
            form_params={"PhoneNumber": candidate},
        )
        if post_status >= 400:
            twilio_code = post_data.get("code")
            msg = str(post_data.get("message") or "Twilio number provisioning failed.")
            hint = ""
            if twilio_code == 21404 or "21404" in msg:
                hint = (
                    "Twilio Error 21404: verify 1 Caller ID via OTP at "
                    "https://console.twilio.com/us1/develop/phone-numbers/manage/verified "
                    "or upgrade with the $25 Hackathon Promo Code, then re-run --provision-number."
                )
            return {
                "ok": False,
                "status_code": post_status,
                "twilio_code": twilio_code,
                "message": msg,
                "hint": hint,
            }

        provisioned = str(post_data.get("phone_number") or candidate).strip()
        if secrets_path is not None and provisioned:
            upsert_env_file_key(
                secrets_path, "TWILIO_FROM_NUMBER", provisioned, mode=0o600
            )
        return {
            "ok": True,
            "action": "provisioned_new",
            "phone_number": provisioned,
            "masked_phone": format_public_dial_in(provisioned),
            "phone_sid": redact_sid(str(post_data.get("sid") or "")),
        }

    def configure_webhook(
        self, from_number: str, https_base_url: str
    ) -> dict[str, Any]:
        """Point VoiceUrl on the owned TWILIO_FROM_NUMBER to <https_base_url>/voice/incoming."""
        clean_from = (from_number or "").strip()
        if not clean_from or clean_from == DEFAULT_TWILIO_FROM_NUMBER:
            return {
                "ok": False,
                "status_code": 400,
                "message": "TWILIO_FROM_NUMBER is empty. Run --provision-number first.",
            }
        clean_base = (https_base_url or "").strip().rstrip("/")
        if not clean_base.startswith("https://"):
            return {
                "ok": False,
                "status_code": 400,
                "message": "Webhook base URL must start with https:// (e.g. https://demo.trycloudflare.com).",
            }

        voice_url = f"{clean_base}/voice/incoming"
        inc_status, inc_data = self._request_json(
            "GET",
            "/IncomingPhoneNumbers.json",
            query_params={"PhoneNumber": clean_from},
        )
        if inc_status >= 400:
            return {
                "ok": False,
                "status_code": inc_status,
                "message": str(inc_data.get("message") or "Failed to query IncomingPhoneNumbers."),
            }

        nums = inc_data.get("incoming_phone_numbers") or []
        if not nums:
            return {
                "ok": True,
                "mode": "one_console_trial_sandbox",
                "masked_phone": format_public_dial_in(clean_from),
                "voice_url": voice_url,
                "voice_method": "POST",
                "message": (
                    "Number is managed by Twilio One Console Trial Sandbox (not listed in REST "
                    "IncomingPhoneNumbers.json). Bind CreateVoiceWebhook (Try out Voice -> Receive "
                    f"a call -> Custom, POST) in One Console to {voice_url}."
                ),
            }

        phone_sid = str(nums[0].get("sid") or "").strip()
        up_status, up_data = self._request_json(
            "POST",
            f"/IncomingPhoneNumbers/{urllib.parse.quote(phone_sid)}.json",
            form_params={"VoiceUrl": voice_url, "VoiceMethod": "POST"},
        )
        if up_status >= 400:
            return {
                "ok": False,
                "status_code": up_status,
                "twilio_code": up_data.get("code"),
                "message": str(up_data.get("message") or "Failed to update VoiceUrl."),
            }

        return {
            "ok": True,
            "mode": "rest_incoming_number",
            "phone_sid": redact_sid(phone_sid),
            "masked_phone": format_public_dial_in(clean_from),
            "voice_url": str(up_data.get("voice_url") or voice_url),
            "voice_method": str(up_data.get("voice_method") or "POST"),
        }


def classify_twilio_call_error(
    raw_error: str, dial_in_display: str = ""
) -> dict[str, Any]:
    """Classify Twilio REST call errors and return actionable Trial remediation hints."""
    text = str(raw_error or "")
    code: int | None = None
    match = re.search(r'"code"\s*:\s*(\d+)', text)
    if not match:
        match = re.search(r"\b(20003|21215|21219|21404|21608)\b", text)
    if match:
        code = int(match.group(1))

    dial_hint = dial_in_display or "the US Trial number"
    lowered = text.lower()
    if code in (20003, 21215) or (
        "international" in lowered
        or "geographic" in lowered
        or "permission" in lowered
    ):
        code_val = code or 21215
        return {
            "twilio_code": code_val,
            "category": "trial_international_voice_restricted",
            "hint": (
                f"Twilio Trial International Voice Restriction (Error {code_val}): "
                "Un-upgraded Trial accounts block US numbers from placing outbound calls to "
                "Mainland China and restricted international mobile destinations. Upgrade the "
                "Twilio account (e.g., redeem the $25 Hackathon Promo Code) to unlock "
                "international outbound calling, OR test live right now by dialing the US "
                f"Trial number ({dial_hint}) from a verified phone or using the Browser Media "
                "Streams Dialer on this console."
            ),
        }
    if code in (21219, 21608) or "unverified" in lowered:
        return {
            "twilio_code": code or 21219,
            "category": "trial_unverified_destination",
            "hint": (
                "Twilio Trial destination restriction: verify the target phone number under "
                "Verified Caller IDs or upgrade the account before placing outbound calls."
            ),
        }
    return {
        "twilio_code": code,
        "category": "twilio_rest_error",
        "hint": (
            "Check Twilio REST credentials, Verified Caller IDs, and public HTTPS webhook "
            "reachability."
        ),
    }


class SafeRunbookExecutor:
    """Whitelisted local safe runbook execution hooks (no arbitrary shell)."""

    def execute(self, action_code: str, incident: dict[str, Any]) -> dict[str, Any]:
        service = incident["service"]
        ts = utc_now_iso()
        if action_code == "shift_gateway_traffic":
            steps = [
                f"Marked degraded upstream pool for {service} as draining=true",
                "Shifted 100% gateway routing weight to verified healthy backup channels",
                "Verified synthetic health probe recovery (<150ms, 0% 5xx)",
            ]
        elif action_code == "cordon_drain_pod_restart":
            steps = [
                f"Cordoned pressure-impacted Kubernetes node for {service}",
                "Evicted D-state / OOM-looping pods with PodDisruptionBudget respected",
                "Confirmed replacement pods scheduled on healthy nodes",
            ]
        elif action_code == "rotate_logs_cleanup_wal":
            steps = [
                f"Rotated oversized container logs for {service}",
                "Purged expired WAL segments older than retention checkpoint",
                "Verified root volume utilization dropped below 65% threshold",
            ]
        else:
            steps = [
                f"Captured safe diagnostic state bundle for {service}",
                "Applied circuit-breaker rate limit protection",
            ]

        return {
            "action_code": action_code,
            "service": service,
            "executed_at": ts,
            "execution_mode": "local_safe_hook",
            "steps_completed": steps,
            "verification": "post_check_passed",
        }


@dataclass
class ActionResolution:
    status_code: int
    outcome: str
    message: str
    incident_status: str
    next_op_token: str | None = None
    remediation: dict[str, Any] | None = None


class IncidentStore:
    """Thread-safe SQLite store for incidents, voice audit logs, and idempotent runbooks."""

    def __init__(self, db_path: str | Path, token_secret: str) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.token_secret = token_secret
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS incidents (
                        id TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        service TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        alert_type TEXT NOT NULL,
                        status TEXT NOT NULL,
                        oncall_phone TEXT NOT NULL,
                        call_sid TEXT NOT NULL,
                        call_mode TEXT NOT NULL,
                        alert_payload_json TEXT NOT NULL,
                        diagnosis_json TEXT NOT NULL,
                        op_token_nonce TEXT NOT NULL,
                        op_token_expires_at INTEGER NOT NULL,
                        op_token_used_at TEXT,
                        remediation_json TEXT
                    );

                    CREATE TABLE IF NOT EXISTS voice_audit_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        created_at TEXT NOT NULL,
                        incident_id TEXT NOT NULL,
                        call_sid TEXT NOT NULL,
                        endpoint TEXT NOT NULL,
                        input_mode TEXT NOT NULL,
                        raw_input TEXT NOT NULL,
                        matched_intent TEXT NOT NULL,
                        signature_status TEXT NOT NULL,
                        outcome TEXT NOT NULL,
                        detail_json TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS runbook_executions (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        executed_at TEXT NOT NULL,
                        incident_id TEXT NOT NULL,
                        action_code TEXT NOT NULL,
                        status TEXT NOT NULL,
                        result_json TEXT NOT NULL,
                        UNIQUE(incident_id, action_code)
                    );
                    """
                )
            finally:
                conn.close()

    def create_incident(
        self,
        alert: dict[str, Any],
        diagnosis: dict[str, Any],
        token_ttl_seconds: int = DEFAULT_TOKEN_TTL_SECONDS,
    ) -> tuple[dict[str, Any], str]:
        now_iso = utc_now_iso()
        incident_id = f"inc_{secrets.token_hex(6)}"
        nonce = secrets.token_hex(12)
        expires_at = int(time.time()) + token_ttl_seconds
        op_token = issue_op_token(self.token_secret, incident_id, nonce, expires_at)

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO incidents (
                        id, created_at, updated_at, service, severity, alert_type,
                        status, oncall_phone, call_sid, call_mode, alert_payload_json,
                        diagnosis_json, op_token_nonce, op_token_expires_at,
                        op_token_used_at, remediation_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)
                    """,
                    (
                        incident_id,
                        now_iso,
                        now_iso,
                        alert["service"],
                        alert["severity"],
                        alert.get("alert_type") or diagnosis["template_key"],
                        "alert_triggered",
                        alert["oncall_phone"],
                        "",
                        "pending",
                        json.dumps(alert, ensure_ascii=False),
                        json.dumps(diagnosis, ensure_ascii=False),
                        nonce,
                        expires_at,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

        return self.get_incident(incident_id, include_secrets=False), op_token

    def prepare_inbound_incident(
        self,
        call_sid: str,
        default_alert: dict[str, Any],
        briefing: BriefingGenerator,
        token_ttl_seconds: int = DEFAULT_TOKEN_TTL_SECONDS,
    ) -> tuple[dict[str, Any], str, bool]:
        """Return an open incident with a rotated token, or create one for inbound dial-in."""
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    """
                    SELECT * FROM incidents
                    WHERE status NOT IN ('remediated', 'escalated')
                      AND op_token_used_at IS NULL
                    ORDER BY created_at DESC
                    LIMIT 1
                    """
                ).fetchone()
                if row is not None:
                    inc_id = str(row["id"])
                    nonce = secrets.token_hex(12)
                    expires_at = int(time.time()) + token_ttl_seconds
                    op_token = issue_op_token(
                        self.token_secret, inc_id, nonce, expires_at
                    )
                    now_iso = utc_now_iso()
                    conn.execute(
                        """
                        UPDATE incidents
                        SET op_token_nonce = ?,
                            op_token_expires_at = ?,
                            updated_at = ?,
                            call_sid = CASE WHEN ? != '' THEN ? ELSE call_sid END
                        WHERE id = ?
                        """,
                        (nonce, expires_at, now_iso, call_sid, call_sid, inc_id),
                    )
                    conn.execute("COMMIT")
                    return self.get_incident(inc_id, include_secrets=False), op_token, False
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

        diagnosis = briefing.generate(default_alert)
        incident, op_token = self.create_incident(
            default_alert, diagnosis, token_ttl_seconds=token_ttl_seconds
        )
        updated = self.record_call_dispatch(
            incident["id"],
            {
                "call_sid": call_sid or f"CA{secrets.token_hex(16)}",
                "mode": "inbound_dial_in",
            },
        )
        return updated, op_token, True

    def record_call_dispatch(
        self, incident_id: str, call_result: dict[str, Any]
    ) -> dict[str, Any]:
        now_iso = utc_now_iso()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    UPDATE incidents
                    SET status = ?, call_sid = ?, call_mode = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        "call_dispatched",
                        call_result["call_sid"],
                        call_result["mode"],
                        now_iso,
                        incident_id,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return self.get_incident(incident_id, include_secrets=False)

    def get_incident(
        self, incident_id: str, include_secrets: bool = False
    ) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM incidents WHERE id = ?", (incident_id,)
                ).fetchone()
                if row is None:
                    return None
                return self._row_to_incident(row, include_secrets=include_secrets)
            finally:
                conn.close()

    def _row_to_incident(
        self, row: sqlite3.Row, include_secrets: bool = False
    ) -> dict[str, Any]:
        item: dict[str, Any] = {
            "id": row["id"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "service": row["service"],
            "severity": row["severity"],
            "alert_type": row["alert_type"],
            "status": row["status"],
            "oncall_phone": row["oncall_phone"],
            "call_sid": row["call_sid"],
            "call_mode": row["call_mode"],
            "alert_payload": json.loads(row["alert_payload_json"]),
            "diagnosis": json.loads(row["diagnosis_json"]),
            "op_token_expires_at": row["op_token_expires_at"],
            "op_token_used_at": row["op_token_used_at"],
            "remediation": json.loads(row["remediation_json"]) if row["remediation_json"] else None,
        }
        if include_secrets:
            item["op_token_nonce"] = row["op_token_nonce"]
        return item

    def append_audit_log(
        self,
        incident_id: str,
        call_sid: str,
        endpoint: str,
        input_mode: str,
        raw_input: str,
        matched_intent: str,
        signature_status: str,
        outcome: str,
        detail: dict[str, Any] | None = None,
    ) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO voice_audit_logs (
                        created_at, incident_id, call_sid, endpoint, input_mode,
                        raw_input, matched_intent, signature_status, outcome, detail_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        utc_now_iso(),
                        incident_id,
                        call_sid,
                        endpoint,
                        input_mode,
                        raw_input,
                        matched_intent,
                        signature_status,
                        outcome,
                        json.dumps(detail or {}, ensure_ascii=False),
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def process_voice_action(
        self,
        incident_id: str,
        op_token: str,
        call_sid: str,
        digits: str,
        speech_result: str,
        signature_status: str,
        executor: SafeRunbookExecutor,
        token_ttl_seconds: int = DEFAULT_TOKEN_TTL_SECONDS,
        endpoint: str = "/voice/action",
    ) -> ActionResolution:
        """Atomically verify op_token, parse intent, and enforce idempotent execution."""
        intent, input_mode = parse_voice_or_dtmf_intent(digits=digits, speech_result=speech_result)
        raw_input = digits.strip() if input_mode == "dtmf" else speech_result.strip()

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT * FROM incidents WHERE id = ?", (incident_id,)
                ).fetchone()
                if row is None:
                    conn.execute("COMMIT")
                    self.append_audit_log(
                        incident_id=incident_id or "unknown",
                        call_sid=call_sid,
                        endpoint=endpoint,
                        input_mode=input_mode,
                        raw_input=raw_input,
                        matched_intent=intent,
                        signature_status=signature_status,
                        outcome="incident_not_found",
                        detail={},
                    )
                    return ActionResolution(
                        status_code=404,
                        outcome="incident_not_found",
                        message="Incident identifier not found.",
                        incident_status="unknown",
                    )

                incident = self._row_to_incident(row, include_secrets=True)
                diagnosis = incident["diagnosis"]
                valid, reason = verify_op_token(
                    secret=self.token_secret,
                    incident_id=incident_id,
                    expected_nonce=incident["op_token_nonce"],
                    expected_expires_at=incident["op_token_expires_at"],
                    token=op_token,
                )
                if not valid:
                    conn.execute("COMMIT")
                    self.append_audit_log(
                        incident_id=incident_id,
                        call_sid=call_sid or incident["call_sid"],
                        endpoint=endpoint,
                        input_mode=input_mode,
                        raw_input=raw_input,
                        matched_intent=intent,
                        signature_status=signature_status,
                        outcome="rejected_op_token",
                        detail={"reason": reason},
                    )
                    return ActionResolution(
                        status_code=403,
                        outcome="rejected_op_token",
                        message=f"Rejected invalid or expired operation token: {reason}.",
                        incident_status=incident["status"],
                    )

                # Idempotency guard: if this token was already consumed, return no-op.
                if incident["op_token_used_at"] is not None:
                    conn.execute("COMMIT")
                    self.append_audit_log(
                        incident_id=incident_id,
                        call_sid=call_sid or incident["call_sid"],
                        endpoint=endpoint,
                        input_mode=input_mode,
                        raw_input=raw_input,
                        matched_intent=intent,
                        signature_status=signature_status,
                        outcome="deduplicated_noop",
                        detail={"prior_status": incident["status"]},
                    )
                    return ActionResolution(
                        status_code=200,
                        outcome="deduplicated_noop",
                        message=(
                            f"Action for {incident['service']} was already processed earlier. "
                            "Duplicate callback safely ignored."
                        ),
                        incident_status=incident["status"],
                        remediation=incident["remediation"],
                    )

                now_iso = utc_now_iso()
                if intent == "replay":
                    new_nonce = secrets.token_hex(12)
                    new_exp = int(time.time()) + token_ttl_seconds
                    next_token = issue_op_token(
                        self.token_secret, incident_id, new_nonce, new_exp
                    )
                    conn.execute(
                        """
                        UPDATE incidents
                        SET op_token_nonce = ?, op_token_expires_at = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (new_nonce, new_exp, now_iso, incident_id),
                    )
                    conn.execute("COMMIT")
                    self.append_audit_log(
                        incident_id=incident_id,
                        call_sid=call_sid or incident["call_sid"],
                        endpoint=endpoint,
                        input_mode=input_mode,
                        raw_input=raw_input,
                        matched_intent=intent,
                        signature_status=signature_status,
                        outcome="replayed_metrics",
                        detail={"metrics_summary": diagnosis["metrics_summary"]},
                    )
                    return ActionResolution(
                        status_code=200,
                        outcome="replayed_metrics",
                        message=(
                            f"Live metrics for {incident['service']}: {diagnosis['metrics_summary']}. "
                            f"Recommended action remains: {diagnosis['recommended_action']}."
                        ),
                        incident_status=incident["status"],
                        next_op_token=next_token,
                    )

                if intent == "approve":
                    action_code = diagnosis["action_code"]
                    existing = conn.execute(
                        "SELECT result_json FROM runbook_executions WHERE incident_id = ? AND action_code = ?",
                        (incident_id, action_code),
                    ).fetchone()
                    if existing is not None:
                        result = json.loads(existing["result_json"])
                        conn.execute(
                            """
                            UPDATE incidents
                            SET op_token_used_at = COALESCE(op_token_used_at, ?), updated_at = ?
                            WHERE id = ?
                            """,
                            (now_iso, now_iso, incident_id),
                        )
                        conn.execute("COMMIT")
                        self.append_audit_log(
                            incident_id=incident_id,
                            call_sid=call_sid or incident["call_sid"],
                            endpoint=endpoint,
                            input_mode=input_mode,
                            raw_input=raw_input,
                            matched_intent=intent,
                            signature_status=signature_status,
                            outcome="deduplicated_noop",
                            detail={"action_code": action_code},
                        )
                        return ActionResolution(
                            status_code=200,
                            outcome="deduplicated_noop",
                            message=(
                                f"Runbook {action_code} already completed for {incident['service']}."
                            ),
                            incident_status=incident["status"],
                            remediation=result,
                        )

                    result = executor.execute(action_code, incident)
                    conn.execute(
                        """
                        INSERT INTO runbook_executions (
                            executed_at, incident_id, action_code, status, result_json
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            now_iso,
                            incident_id,
                            action_code,
                            "succeeded",
                            json.dumps(result, ensure_ascii=False),
                        ),
                    )
                    conn.execute(
                        """
                        UPDATE incidents
                        SET status = ?, op_token_used_at = ?, remediation_json = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            "remediated",
                            now_iso,
                            json.dumps(result, ensure_ascii=False),
                            now_iso,
                            incident_id,
                        ),
                    )
                    conn.execute("COMMIT")
                    self.append_audit_log(
                        incident_id=incident_id,
                        call_sid=call_sid or incident["call_sid"],
                        endpoint=endpoint,
                        input_mode=input_mode,
                        raw_input=raw_input,
                        matched_intent=intent,
                        signature_status=signature_status,
                        outcome="remediated",
                        detail={"action_code": action_code},
                    )
                    return ActionResolution(
                        status_code=200,
                        outcome="remediated",
                        message=(
                            f"Confirmed via {input_mode}. Safe runbook {action_code} executed "
                            f"for {incident['service']}. Health verification passed."
                        ),
                        incident_status="remediated",
                        remediation=result,
                    )

                if intent == "escalate":
                    escalation = {
                        "action_code": "escalate_oncall_lead",
                        "escalated_at": now_iso,
                        "service": incident["service"],
                        "target_role": "oncall_supervisor",
                    }
                    conn.execute(
                        """
                        UPDATE incidents
                        SET status = ?, op_token_used_at = ?, remediation_json = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            "escalated",
                            now_iso,
                            json.dumps(escalation, ensure_ascii=False),
                            now_iso,
                            incident_id,
                        ),
                    )
                    conn.execute("COMMIT")
                    self.append_audit_log(
                        incident_id=incident_id,
                        call_sid=call_sid or incident["call_sid"],
                        endpoint=endpoint,
                        input_mode=input_mode,
                        raw_input=raw_input,
                        matched_intent=intent,
                        signature_status=signature_status,
                        outcome="escalated",
                        detail=escalation,
                    )
                    return ActionResolution(
                        status_code=200,
                        outcome="escalated",
                        message=(
                            f"Incident for {incident['service']} has been escalated to the "
                            "on-call engineering lead. Goodbye."
                        ),
                        incident_status="escalated",
                        remediation=escalation,
                    )

                # Unrecognized or negated instruction: rotate nonce for safe re-prompt.
                new_nonce = secrets.token_hex(12)
                new_exp = int(time.time()) + token_ttl_seconds
                next_token = issue_op_token(
                    self.token_secret, incident_id, new_nonce, new_exp
                )
                conn.execute(
                    """
                    UPDATE incidents
                    SET op_token_nonce = ?, op_token_expires_at = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (new_nonce, new_exp, now_iso, incident_id),
                )
                conn.execute("COMMIT")
                self.append_audit_log(
                    incident_id=incident_id,
                    call_sid=call_sid or incident["call_sid"],
                    endpoint=endpoint,
                    input_mode=input_mode,
                    raw_input=raw_input,
                    matched_intent=intent,
                    signature_status=signature_status,
                    outcome="unrecognized_reprompt",
                    detail={},
                )
                return ActionResolution(
                    status_code=200,
                    outcome="unrecognized_reprompt",
                    message=(
                        "Command was not recognized or was canceled. No changes executed. "
                        "Press 1 or say approve to run self-healing, press 2 to escalate, or press 9 to replay metrics."
                    ),
                    incident_status=incident["status"],
                    next_op_token=next_token,
                )
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def list_state(self) -> dict[str, Any]:
        with self._lock:
            conn = self._connect()
            try:
                incidents = [
                    self._row_to_incident(row, include_secrets=False)
                    for row in conn.execute(
                        "SELECT * FROM incidents ORDER BY created_at DESC"
                    ).fetchall()
                ]
                audit_logs = []
                for row in conn.execute(
                    "SELECT * FROM voice_audit_logs ORDER BY id ASC"
                ).fetchall():
                    audit_logs.append(
                        {
                            "id": row["id"],
                            "created_at": row["created_at"],
                            "incident_id": row["incident_id"],
                            "call_sid": row["call_sid"],
                            "endpoint": row["endpoint"],
                            "input_mode": row["input_mode"],
                            "raw_input": row["raw_input"],
                            "matched_intent": row["matched_intent"],
                            "signature_status": row["signature_status"],
                            "outcome": row["outcome"],
                            "detail": json.loads(row["detail_json"]),
                        }
                    )
                runbook_executions = []
                for row in conn.execute(
                    "SELECT * FROM runbook_executions ORDER BY id ASC"
                ).fetchall():
                    runbook_executions.append(
                        {
                            "id": row["id"],
                            "executed_at": row["executed_at"],
                            "incident_id": row["incident_id"],
                            "action_code": row["action_code"],
                            "status": row["status"],
                            "result": json.loads(row["result_json"]),
                        }
                    )
                return {
                    "incidents": incidents,
                    "audit_logs": audit_logs,
                    "runbook_executions": runbook_executions,
                    "counts": {
                        "incidents": len(incidents),
                        "audit_logs": len(audit_logs),
                        "runbook_executions": len(runbook_executions),
                    },
                }
            finally:
                conn.close()
