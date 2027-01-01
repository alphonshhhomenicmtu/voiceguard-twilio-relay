# VoiceGuard Relay — Pre-Submission Launch Checklist

> Target: Twilio Voice AI Hackathon (`https://twilio.devpost.com/rules`, closes January 25, 2027 at 5:00 PM PT).

## 1. Verified Local Engineering & Security Gates

| Gate | Command / Evidence | Status |
| --- | --- | --- |
| Strict TypeScript (Client + Server) | `npm run typecheck` & `npm run build:server` — `0` errors | PASS |
| Production Web & Server Builds | `npm run build` & `npm run build:server` — `0` errors | PASS |
| Automated Test Suite (Vitest) | `npm test` — **`115 / 115` passed** across `13` suites (`0` failed, `0` skipped), including mocked adversarial LLM fail-closed & timeout fallback tests | PASS |
| Twilio ConversationRelay Protocol Conformance | `/ws/conversation-relay` emits strictly spec-compliant `{type:"text",token,last}` frames only (no `session_ready`, no Media Streams `clear`, no outbound `error`, no non-spec `voiceguard` top-level metadata); `/ws/media-stream` operates as a separate `<Connect><Stream>` mode emitting `{event:"clear",streamSid}` | PASS |
| PII Redaction Hardening | Covers spoken-digit/period-paused ASR SSNs, `"dash"` separators, informal `"my social is ..."`, Luhn PANs, IBANs, compact/E.164 phones, spoken emails, and cross-turn split SSN/card fragments, plus Unicode defense-in-depth for API/web inputs | PASS |
| Firewall & Auth Hardening | Rejects negative monetary amounts, cumulative smurfing caps (`$120 + $120`), prompt-injection overrides, and unauthorized transfers; locks `/api/sessions*` behind timing-safe `ADMIN_API_TOKEN` Bearer auth with no wildcard CORS; defaults `DEFAULT_CALLER_VERIFIED=false` (fail-closed); requires configured 4–12 digit DTMF PIN + 3-attempt lockout | PASS |
| 30-Scenario Policy-Regression Suite | `node scripts/wave9q_adversarial_bench.mjs --strict` — `30 / 30` passed (`PII 8/8`, `Policy 8/8`, `WS/Auth 9/9`, `Determinism 5/5`) across macOS & Linux x86_64 Docker | PASS |
| 105-Scenario Corpus & 25-Call Local WS Overhead Bench | `npm run stress:bench` — `55/55` scripted adversarial cases blocked, `0/50` curated benign fixture false positives, `25/25` concurrent signed local WS calls (`25/25` protocol compliant, `25/25` valid SHA-256 chains, `25/25` zero raw PII). Local server-side overhead (excludes PSTN/STT/LLM/TTS): ConversationRelay policy-dispatch P50 `33.63 ms` / P95 `42.84 ms` / **P99 `42.86 ms`**; Media Streams `clear` dispatch P50 `1.97 ms` / P95 `6.19 ms` / **P99 `6.27 ms`** (+ `60 ms` 3-frame VAD window ≈ `66.3 ms` local server-side overhead); `SIGTERM` drain `6.8 ms` (`ExitCode 0`, `5/5` WS `1001`) | PASS |
| Offline Twilio Binder Dry-Run | `npm run twilio:dry-run` — `verdict: "PASS"` (signed TwiML, strict ConversationRelay & Media Streams handshakes, Bearer-authenticated ledger check) | PASS |
| Secret & Path Hygiene | `gitleaks detect` (`0` leaks in git & working tree), `0` local developer home-directory paths, `bash -n scripts/deploy_cloud_run.sh` PASS | PASS |

---

## 2. External-Account Prerequisites Required Before January 25, 2027 Submission

Both items below require external accounts/credentials (not executed during offline local hardening) and should be completed before publishing the final Devpost entry:

### Prerequisite A — Active Dialable E.164 Twilio Phone Number (Official Rules Section 4)
1. Provision or activate an E.164 Twilio Voice phone number (via the hackathon Twilio promo code or active Twilio account).
2. Redeploy the hardened container image (`src/server/`) to Cloud Run with `--max-instances=1` (keeps the in-memory SHA-256 session ledger consistent on a single container; keep `--min-instances=0` when idle for `$0` cost, or pass `--min-instances=1` only during live judging to avoid cold starts):
   ```bash
   TWILIO_AUTH_TOKEN="${TWILIO_AUTH_TOKEN}" \
   ADMIN_API_TOKEN="${ADMIN_API_TOKEN}" \
   GEMINI_API_KEY="${GEMINI_API_KEY}" \
     ./scripts/deploy_cloud_run.sh --execute
   # Optional for live judging day only (eliminates ~500-1500ms cold start):
   # ./scripts/deploy_cloud_run.sh --execute --min-instances=1
   ```
3. Bind the Twilio phone number Voice webhook to Mode A (`/twiml/voice`) or Mode B (`/twiml/media-stream`) and verify live signed TwiML + WSS handshake + SHA-256 receipt integrity:
   ```bash
   TWILIO_ACCOUNT_SID="${TWILIO_ACCOUNT_SID}" \
   TWILIO_AUTH_TOKEN="${TWILIO_AUTH_TOKEN}" \
   ADMIN_API_TOKEN="${ADMIN_API_TOKEN}" \
   TWILIO_PHONE_NUMBER="${TWILIO_PHONE_NUMBER}" \
     node scripts/bind_and_verify_twilio.mjs --receipt-out tmp/twilio-live-bind-receipt.json
   ```
4. Place a live PSTN call to `${TWILIO_PHONE_NUMBER}` to record real Twilio ConversationRelay audio, barge-in interruption, and Bearer-verified `/api/sessions/<CallSid>/verify` receipts, then paste the dialable E.164 number into the Devpost submission form.

### Prerequisite B — Live LLM API Key Configuration (`src/core/llmAdapter.ts`)
- `src/core/llmAdapter.ts` is already wired upstream of `PolicyFirewall.evaluate()` in `RelaySession` supporting both **Gemini REST** (`GEMINI_API_KEY`) and **OpenAI-compatible Chat Completions** (`OPENAI_API_KEY` + optional `VOICEGUARD_LLM_BASE_URL`), with automatic zero-key fallback to `interpretCallerUtterance()` when unset.
- Supply `GEMINI_API_KEY` or `OPENAI_API_KEY` via Cloud Run environment/Secret Manager at deploy time to enable live open-ended conversational turns while keeping deterministic fail-closed policy enforcement and PII scrubbing active.
