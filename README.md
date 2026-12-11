# Voice AI On-Call Incident Responder

Zero-dependency Python 3 prototype built for the **Twilio Voice AI Hackathon** (*The Voice AI Agent* track). When a P0 infrastructure or AI gateway alert fires (e.g., `sub2api` upstream 5xx surge, Kubernetes node OOM / D-state stall, or disk saturation), the agent synthesizes a concise root-cause voice briefing, dispatches an authenticated on-call voice session via **Twilio `Media Streams` WebSocket** (Free Trial ready) or **Twilio `ConversationRelay` WebSocket** (with `<Gather input="dtmf speech">` compatibility mode), executes an idempotent local safe runbook, and exposes a live **Judge & Ops Incident Console** backed by SQLite.

## Architecture

```mermaid
flowchart LR
    A["Monitoring / Alertmanager\nPOST /alert/trigger"] --> B["BriefingGenerator\n(OpenRouter Free LLM + Deterministic Fallback)"]
    B --> C["IncidentStore (SQLite WAL)\n+ One-Time op_token"]
    C --> D["TwilioCallAdapter\n(Dry-Run / Twilio Calls REST)"]
    D --> E["On-Call Engineer Phone"]
    E -->|"POST /voice/twiml or /voice/incoming\n(HMAC-SHA1 verified)"| F["<Connect><Stream> (?mode=stream, Trial-ready)\n<Connect><ConversationRelay> (default) or ?mode=gather"]
    F -->|"GET /voice/stream (8kHz u-law + VAD + DTMF)\nGET /voice/relay (setup / interrupt / prompt / dtmf)"| G["Bilingual Intent & Negation Guard"]
    G -->|"1 / 'approve' / '确认切流'"| H["SafeRunbookExecutor\n(Idempotent Whitelisted Hook)"]
    G -->|"2 / 'escalate' / '升级'"| I["Escalate to On-Call Lead"]
    G -->|"9 / 'replay' / '复播'"| F
    H --> J["GET / (Ops Console) & GET /api/incidents\nFull Voice Audit Trail"]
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
| `GET /` | Single-page Judge & Live Demo Ops Incident Console | Read-only UI (`POST /api/trigger-call` gated) |
| `GET /api/incidents` | Masked incidents, active diagnosis, dial-in status & audit logs | Phone numbers masked (`+***-***-XXXX`) |
| `POST /api/trigger-call` | Passcode-gated outbound Twilio call trigger for live judge testing | `DEMO_PASSCODE` + 30s cooldown + config `400` guard |
| `POST /alert/trigger` | Ingest P0 alert JSON, synthesize diagnosis, dispatch call (or dry-run) | JSON schema validation |
| `POST /voice/incoming` | Inbound Twilio dial-in webhook binding to active/new P0 incident | `X-Twilio-Signature` (HMAC-SHA1) |
| `POST /voice/twiml` | Serve `<ConversationRelay>`, `<Stream>` (`?mode=stream`), or `<Gather>` XML | `X-Twilio-Signature` (HMAC-SHA1) + `op_token` |
| `GET /voice/stream` | RFC 6455 WebSocket for Twilio `Media Streams` (8kHz μ-law VAD, outbound chime, DTMF) | `X-Twilio-Signature` + atomic single-use `op_token` |
| `GET /voice/relay` | Standard RFC 6455 WebSocket for Twilio `ConversationRelay` (`setup`, `prompt`, `dtmf`, `interrupt`, `text`, `end`) | `X-Twilio-Signature` + atomic single-use `op_token` |
| `POST /voice/action` | Legacy `<Gather>` callback for DTMF (`1`/`2`/`9`) or speech confirmation | `X-Twilio-Signature` + atomic single-use `op_token` |
| `GET /health` | Read-only service health, voice mode, WebSocket URLs, and counters | Read-only |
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
| `TWILIO_VOICE_MODE` | `relay` | Default TwiML mode: `stream` (`<Stream>`, Trial-ready), `relay` (`<ConversationRelay>`), or `gather` (`<Gather>`) |
| `DEMO_PASSCODE` | `""` | Required passcode for `POST /api/trigger-call` in the Judge Ops Console |
| `ONCALL_TEST_TO_NUMBER` | `""` | Optional default E.164 destination number for Judge Console calls |
| `TWILIO_DRY_RUN` | `1` | `1` simulates calls locally; set `0` with credentials for real Twilio REST API |
| `TWILIO_ACCOUNT_SID` | `""` | Twilio Account SID (`AC...`) |
| `TWILIO_AUTH_TOKEN` | `""` | Enables strict `X-Twilio-Signature` HMAC-SHA1 verification on HTTP + WS |
| `TWILIO_FROM_NUMBER` | `+15550100001` | Twilio trial/purchased voice-enabled E.164 caller number |
| `ONCALL_TOKEN_SECRET` | random per boot | Stable HMAC secret for signing one-time `op_token` parameters |
| `OPENROUTER_API_KEY` | `""` | Optional; enables LLM voice script generation with deterministic template fallback |
| `OPENROUTER_MODEL` | `nvidia/nemotron-3.5-super-vl:free` | OpenRouter model ID |

## Connecting a Live Twilio Number & Tunnel (`cloudflared` / `ngrok`)

`cloudflared` (`2026.7.1`) is installed locally at `/opt/homebrew/bin/cloudflared` (`ngrok` is an optional alternative). The server also auto-loads `../.secrets/twilio_env.txt` and `.env` when environment variables are unset:

1. **Verify Twilio REST readiness (read-only)**:
   ```bash
   python3 server.py --check-twilio
   ```
   - On a fresh Twilio Trial account, provisioning or calling external numbers raises **Twilio Error `21404`** until you complete 1 Verified Caller ID OTP at `https://console.twilio.com/us1/develop/phone-numbers/manage/verified` or upgrade the account with the `$25` Hackathon Promo Code.
2. **Provision 1 US voice+SMS number** (reuses existing number if already owned and writes `TWILIO_FROM_NUMBER` to `0600` secrets):
   ```bash
   python3 server.py --provision-number
   ```
3. **Expose local port `8088` over HTTPS/WSS** (`cloudflared` or `ngrok http 8088`):
   ```bash
   cloudflared tunnel --url http://127.0.0.1:8088
   ```
4. **Configure inbound dial-in webhook** (`VoiceUrl=<https_base_url>/voice/incoming`):
   ```bash
   python3 server.py --configure-webhook https://your-tunnel.trycloudflare.com
   ```
5. **Start the server + Judge Console (`GET /`)**:
   ```bash
   TWILIO_VOICE_MODE=stream \
   PUBLIC_BASE_URL=https://your-tunnel.trycloudflare.com \
   TWILIO_DRY_RUN=0 \
   DEMO_PASSCODE="your-judge-passcode" \
   python3 server.py --port 8088
   ```
   - Use `TWILIO_VOICE_MODE=stream` on **Free Trial** accounts (`Media Streams` `/voice/stream` works immediately before upgrade). Switch to `TWILIO_VOICE_MODE=relay` after upgrading the Twilio account for `ConversationRelay`.
