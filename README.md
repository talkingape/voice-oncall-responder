# Voice AI On-Call Incident Responder

Zero-dependency Python 3 prototype built for the **Twilio Voice AI Hackathon** (*The Voice AI Agent* track). When a P0 infrastructure or AI gateway alert fires (e.g., `sub2api` upstream 5xx surge, Kubernetes node OOM / D-state stall, or disk saturation), the agent synthesizes a concise root-cause voice briefing, dispatches an authenticated on-call voice session via **Twilio `ConversationRelay` WebSocket** (with `<Gather input="dtmf speech">` compatibility mode), executes an idempotent local safe runbook, and records every interaction in SQLite.

## Architecture

```mermaid
flowchart LR
    A["Monitoring / Alertmanager\nPOST /alert/trigger"] --> B["BriefingGenerator\n(OpenRouter Free LLM + Deterministic Fallback)"]
    B --> C["IncidentStore (SQLite WAL)\n+ One-Time op_token"]
    C --> D["TwilioCallAdapter\n(Dry-Run / Twilio Calls REST)"]
    D --> E["On-Call Engineer Phone"]
    E -->|"POST /voice/twiml\n(HMAC-SHA1 verified)"| F["<Connect><ConversationRelay>\n(Default) or ?mode=gather"]
    F -->|"GET /voice/relay (RFC 6455 WS)\nsetup / interrupt / prompt / dtmf"| G["Bilingual Intent & Negation Guard"]
    G -->|"1 / 'approve' / '确认切流'"| H["SafeRunbookExecutor\n(Idempotent Whitelisted Hook)"]
    G -->|"2 / 'escalate' / '升级'"| I["Escalate to On-Call Lead"]
    G -->|"9 / 'replay' / '复播'"| F
    H --> J["GET /incidents & GET /health\nFull Voice Audit Trail"]
```

## Quick Start (Zero External Dependencies)

Run directly with standard Python 3 (`>=3.10`, tested on `3.14.6`):

```bash
# 1. Run all unit & end-to-end WebSocket/HTTP tests with strict warnings
python3 -W default -m unittest discover -s . -p "test_*.py" -v

# 2. Run one-click end-to-end simulated on-call demo (ConversationRelay WS + Gather fallback)
python3 server.py --demo
```

## HTTP & WebSocket Endpoints

| Method & Path | Purpose | Auth / Guards |
|---|---|---|
| `POST /alert/trigger` | Ingest P0 alert JSON, synthesize diagnosis, dispatch call (or dry-run) | JSON schema validation |
| `POST /voice/twiml` | Serve native `<Response><Connect><ConversationRelay>` XML (or `?mode=gather`) | `X-Twilio-Signature` (HMAC-SHA1) + `op_token` |
| `GET /voice/relay` | Standard RFC 6455 WebSocket for Twilio `ConversationRelay` (`setup`, `prompt`, `dtmf`, `interrupt`, `text`, `end`) | `X-Twilio-Signature` + atomic single-use `op_token` |
| `POST /voice/action` | Legacy `<Gather>` callback for DTMF (`1`/`2`/`9`) or speech confirmation | `X-Twilio-Signature` + atomic single-use `op_token` |
| `GET /health` | Read-only service health, voice mode, WebSocket URL, and counters | Read-only |
| `GET /incidents` | Read-only incidents, `runbook_executions`, and `voice_audit_logs` (nonces redacted) | Read-only |

### Example Alert Trigger (`curl`)

```bash
cp .env.example .env
python3 server.py --port 8088
```

```bash
curl -s -X POST http://127.0.0.1:8088/alert/trigger \
  -H "Content-Type: application/json" \
  -d '{
    "service": "sub2api-gateway-prod",
    "severity": "P0",
    "alert_type": "sub2api_upstream_5xx",
    "oncall_phone": "+15550108888",
    "metrics": {"http_5xx_rate": "38.4%", "tp99_ms": 4820}
  }' | python3 -m json.tool
```

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORT` | `8088` | HTTP/WebSocket listen port |
| `PUBLIC_BASE_URL` | `http://127.0.0.1:8088` | Public HTTPS origin for Twilio callbacks, `wss://` relay URL & HMAC verification |
| `TWILIO_VOICE_MODE` | `relay` | Default TwiML mode: `relay` (`<ConversationRelay>`) or `gather` (`<Gather>`) |
| `TWILIO_DRY_RUN` | `1` | `1` simulates calls locally; set `0` with credentials for real Twilio REST API |
| `TWILIO_ACCOUNT_SID` | `""` | Twilio Account SID (`AC...`) |
| `TWILIO_AUTH_TOKEN` | `""` | Enables strict `X-Twilio-Signature` HMAC-SHA1 verification on HTTP + WS |
| `TWILIO_FROM_NUMBER` | `+15550100001` | Twilio trial/purchased voice-enabled E.164 caller number |
| `ONCALL_TOKEN_SECRET` | random per boot | Stable HMAC secret for signing one-time `op_token` parameters |
| `OPENROUTER_API_KEY` | `""` | Optional; enables LLM voice script generation with deterministic template fallback |
| `OPENROUTER_MODEL` | `nvidia/nemotron-3.5-super-vl:free` | OpenRouter model ID |

## Connecting a Twilio Trial Number (When Ready for Live Recording)

1. Expose local port `8088` over HTTPS/WSS (e.g. `cloudflared tunnel --url http://127.0.0.1:8088` or `ngrok http 8088`).
2. Copy the HTTPS origin into `PUBLIC_BASE_URL`, set `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM_NUMBER`, `ONCALL_TOKEN_SECRET`, and `TWILIO_DRY_RUN=0`.
3. In Twilio Console -> Verified Caller IDs, verify your destination phone number (required for Twilio Trial accounts).
4. Trigger `POST /alert/trigger` with your verified phone number in `oncall_phone`; Twilio fetches `/voice/twiml`, upgrades `/voice/relay` via `ConversationRelay` WebSocket (`wss://.../voice/relay`), verifies `X-Twilio-Signature`, and logs the live session into `.data/oncall_incidents.db`.
