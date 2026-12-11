# Twilio Voice AI Hackathon — Submission Pack & Payout Checklist

- **Event URL**: `https://twilio.devpost.com/`
- **Target Track**: **Track 1 — The Voice AI Agent** (`$30,000` total pool: `$7,500` 1st / `$3,000` 2nd / `$1,500` Honorable Mention ×3 per track)
- **Timeline**: Submission closes **2027-01-25 17:00 PT** · Winners announced **2027-02-19**

---

## 1. Stage-1 Baseline Viability — 100% Native Compliance Verified

Per official `twilio.devpost.com` rules, Stage-1 Baseline Viability requires:
1. Incorporating at least one designated Twilio Voice AI product: **`Media Streams`** (implemented natively on `/voice/stream`, Free Trial ready), **`ConversationRelay`** (implemented natively on `/voice/relay`), **`Agent Connect`**, or **`Elastic SIP Trunking`**.
2. Providing a **public GitHub repository** (OSI open-source license, e.g., MIT), a **< 3 minute demo video**, and a **testable phone number / live sandbox endpoint** for judges.

> **Status**: **Stage-1 architecture is natively complete (`Media Streams` + `ConversationRelay` + `<Gather>` + Judge Ops Console + Browser Dialer)** with zero third-party dependencies:
> - `POST /voice/twiml` & `POST /voice/incoming` support `?mode=stream` returning `<Response><Say>...</Say><Connect><Stream url="wss://<host>/voice/stream">` (works on Free Trial & One Console Sandbox numbers via reverse-proxy `PUBLIC_BASE_URL` / `X-Forwarded-Proto` reconstruction), `<Connect><ConversationRelay url="wss://<host>/voice/relay">`, and `?mode=gather` fallback.
> - `GET /voice/stream` implements RFC 6455 WebSocket + Twilio Media Streams JSON (`connected`, `start`, `media` 8kHz μ-law VAD RMS analysis, `dtmf`, `mark`, `stop`) and synthesizes pure-Python 8kHz μ-law confirmation chimes back over the stream.
> - `GET /voice/relay` implements RFC 6455 WebSocket handshake (`X-Twilio-Signature` HMAC-SHA1 verified) and full ConversationRelay JSON turn-taking (`setup`, `interrupt`, `dtmf`, `prompt`, `text`, `end`).
> - `GET /` serves the Judge & Live Demo Ops Console (`GET /api/incidents`, passcode + 30s cooldown-protected `POST /api/trigger-call` with friendly `20003`/`21215` Trial guidance, plus an embedded zero-dependency **Browser Media Streams Dialer** with Web Audio API 8kHz μ-law playback for instant judge testing and `<3:00` demo video recording).
> - Live One Console Trial Sandbox (`+1 (737) ***-8034`) is wired over `cloudflared` HTTPS/WSS to `POST /voice/incoming` (`main` branch live); remaining before clicking *Submit* on Devpost: record and attach the `< 3:00` demo video (and optionally apply the `$25` Hackathon Promo Code to unlock outbound international calling beyond US/verified numbers).

---

## 2. Devpost Submission Copy (Ready to Paste, English)

### Tagline
**Voice-first SRE incident responder that wakes on-call engineers with root-cause briefings and executes HMAC-verified, idempotent self-healing over a single phone call.**

### Inspiration
When a P0 incident hits at 3:00 AM—an AI gateway returning 50% upstream 5xx errors or a Kubernetes worker node stuck with OOM kills and D-state processes—traditional paging tools only send an unreadable text blurb. Engineers still have to wake up, open a laptop, VPN in, check dashboards, and manually run a remediation script. We built **Voice AI On-Call Incident Responder** so engineers can hear an immediate, plain-English root-cause diagnosis on the phone and safely authorize remediation with one spoken word or keypad press.

### What it does
1. **Alert Ingestion & AI Diagnosis (`POST /alert/trigger`)**: Receives structured P0 telemetry (`sub2api` upstream 5xx, Kubernetes node OOM/D-state, disk saturation) and synthesizes a terse spoken incident brief via OpenRouter LLMs, with automatic deterministic template fallback when external LLM endpoints time out.
2. **Real-Time Interactive Voice Briefing**: Calls the on-call engineer via Twilio and delivers root cause, blast radius, live metrics, and a single safe recommended remediation action.
3. **Bilingual Speech & DTMF Guardrails**: Supports both spoken commands (`"approve"`, `"failover"`, `"确认切流"`) and DTMF (`1` remediate, `2` escalate, `9` replay metrics), protected by a negation filter (`"do not approve"` / `"不要切流"` never executes).
4. **Zero-Trust Webhook Security & Idempotency**: Enforces Twilio `X-Twilio-Signature` (HMAC-SHA1), single-use cryptographic `op_token` rotation per turn, and SQLite transactional `UNIQUE(incident_id, action_code)` locks so duplicate webhook retries never run a remediation twice.

### How we built it
- **Zero-bloat Python 3 backend** (`agent_core.py`, `server.py`) backed by **SQLite WAL** for full incident timelines, voice turn audit logs, and runbook execution proofs.
- **Native Twilio `Media Streams` (`/voice/stream`) + `ConversationRelay` (`/voice/relay`) + `<Gather>` transport** (`TwilioCallAdapter`, `TwilioRestClient`, RFC 6455 WebSocket server, pure-Python 8kHz μ-law codec/VAD, and TwiML builders) with full `dry-run` simulation for reproducible CI testing.
- **Judge & Live Demo Ops Console (`GET /`)**: Single-page responsive console polling `/api/incidents` for real-time P0 diagnosis and SQLite audit history, with a passcode- and cooldown-guarded `POST /api/trigger-call` endpoint for judge testing.
- **Whitelisted Safe Runbooks (`SafeRunbookExecutor`)**: Instead of arbitrary LLM shell execution, spoken confirmation maps strictly to pre-audited operational hooks (traffic drain/failover, node cordon & reschedule, WAL/log cleanup).

### Challenges we ran into
- **LLM latency vs. voice turn-taking**: External LLM calls can spike past Twilio's webhook timeout. We bounded OpenRouter calls at `3.5s` and fell back seamlessly to deterministic SRE templates so a call never drops silently.
- **Webhook replay & spoken ambiguity**: Twilio retries callbacks on transient network glitches, and voice STT can capture negative phrases containing action keywords. Solving both required atomic SQLite nonce consumption plus an explicit negation regex guard prior to intent matching.

### Accomplishments that we're proud of
- Full end-to-end verification suite (`test_voice_agent.py`) passing 100% offline with zero third-party dependencies, including HMAC tamper rejection, duplicate retry deduplication, and negation safety checks.
- Clean auditability via `GET /incidents`, recording every Twilio signature check, spoken transcript, and idempotent remediation result.

---

## 3. 3-Minute Demo Video Frame-by-Frame Script (`0:00 – 2:50`)

Maps directly to Stage-2 scoring criteria (*Technological Implementation*, *Design*, *Potential Impact*, *Innovation*, *Presentation*).

| Time | Scene / Screen Visual | Spoken Voiceover (English) | Scoring Criterion Highlighted |
|---|---|---|---|
| **0:00 – 0:25** | Split screen: Pager alert storm vs. 3 AM laptop terminal | *"At 3 AM, an alert says `HTTP 5xx > 38%`. You don't want to open a laptop just to drain a failing upstream pool. Meet Voice AI On-Call Incident Responder."* | Potential Impact, Presentation |
| **0:25 – 0:50** | Mermaid architecture diagram (`README.md`) | *"Our agent ingests P0 alerts, synthesizes a root-cause brief with deterministic fallback, streams real-time `ConversationRelay` WebSocket turns over Twilio, and guards every runbook behind HMAC-SHA1 and one-time tokens."* | Technological Implementation |
| **0:50 – 1:35** | Live call / `--demo` terminal + phone speaker audio | *"Let's trigger a P0 `sub2api` upstream 5xx outage. Twilio opens our `<ConversationRelay>` WebSocket stream, speaks the welcome greeting, handles caller barge-in (`interrupt`) smoothly, and responds to DTMF `9` with live TP99 and 5xx numbers while rotating the one-time `op_token`."* | Design, Natural Turn-Taking |
| **1:35 – 2:05** | Spoken confirmation (`"approve failover"`) + negation demo | *"Now I say 'do not approve'—our negation guard blocks execution and replies over the same WebSocket session. Next I say 'approve failover'—the whitelisted traffic-shift hook fires once, sends the final `text` frame, and gracefully terminates the call with `end`."* | Innovation, Safety Engineering |
| **2:05 – 2:35** | Terminal replay of `403` tampered signature + `deduplicated_noop` + `GET /incidents` JSON | *"What if an attacker spoofs a webhook or Twilio retries three times? Missing HMAC signatures are rejected with 403, and duplicate retries return a clean no-op while SQLite keeps runbook executions at strictly one."* | Technological Implementation |
| **2:35 – 2:50** | Test suite `100% PASS` + GitHub repo card | *"Zero bloat, full auditability, and ready for real-world SRE teams. Code and setup guide are open-source in our repo—thanks for watching!"* | Presentation |

---

## 4. Post-Win Payout & Compliance Checklist (Devpost + W-8BEN + PayPal USD)

- [ ] **GitHub & Video Compliance**: Public repository under MIT License, no secrets committed (`grep` clean), video `< 3:00` hosted on YouTube/Vimeo, live Twilio phone number active during judging window (**2027-01-25 – 2027-02-19**).
- [ ] **Devpost Payout Method**: Select **PayPal** (USD international prize disbursement).
- [ ] **Exact Legal Name Consistency**: Ensure **Devpost account legal name**, **IRS Form W-8BEN Line 1** (Romanized legal name per Passport/ID), and **PayPal verified account holder name** match character-for-character.
- [ ] **IRS Form W-8BEN (Individual Non-U.S. Person)**:
  - [ ] Part I Line 1: Full legal name matching PayPal & Passport/ID.
  - [ ] Part I Line 2: Country of citizenship.
  - [ ] Part I Line 3 & 4: Permanent residence address & mailing address.
  - [ ] Part I Line 6a: **Foreign Tax Identifying Number (FTIN)** (National ID / Taxpayer ID) so processing does not stall.
  - [ ] Part I Line 8: Date of birth (`MM-DD-YYYY`).
  - [ ] Part II (Claim of Tax Treaty Benefits, if prompted by payout processor): Select applicable country and follow platform W-8BEN wizard prompts accurately.
  - [ ] Part III: Electronic signature + date + capacity (`Self`).
- [ ] **PayPal Receiving Readiness**:
  - [ ] Confirm PayPal account has completed identity verification (KYC) and has no receiving limits.
  - [ ] Enable USD currency balance or confirm automatic USD receipt without rejection.
  - [ ] Never share payout links or tax documents in public repositories or logs.
