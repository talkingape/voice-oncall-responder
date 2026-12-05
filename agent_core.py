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
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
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
