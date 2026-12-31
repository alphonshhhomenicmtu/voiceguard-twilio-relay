# VoiceGuard Relay — Pre-Submission Launch Checklist

> Target: Twilio Voice AI Hackathon (`https://twilio.devpost.com/rules`, closes January 25, 2027 at 5:00 PM PT).

## 1. Verified Local Engineering & Security Gates

| Gate | Command / Evidence | Status |
| --- | --- | --- |
| Strict TypeScript (Client + Server) | `npm run typecheck` & `tsc -p tsconfig.server.json --noEmit` — `0` errors | PASS |
| Production Web & Server Builds | `npm run build` & `npm run build:server` — `0` errors | PASS |
| Automated Test Suite (Vitest) | `npm test` — **`96 / 96` passed** across `11` suites (`0` failed, `0` skipped) | PASS |
| Twilio ConversationRelay Protocol Conformance | `/ws/conversation-relay` emits strictly spec-compliant `{type:"text",token,last}` frames only (no `session_ready`, no Media Streams `clear`, no outbound `error`, no non-spec `voiceguard` top-level metadata); `/ws/media-stream` emits `{event:"clear",streamSid}` | PASS |
| PII Redaction Hardening | Closed all 11 audited bypass vectors (ASR period pauses, spoken `"dash"` separators, NFKC Mathematical Bold digits & fullwidth email, unlabeled comma SSNs, informal `"my social is ..."`, compact `(415)555-0199` & labeled contiguous phones, arbitrary spoken email TLDs, and cross-turn split SSN/card fragments) | PASS |
| Firewall & Auth Hardening | Closed Unicode minus (`−$150` / `\u2212`) & en-dash sign-reversal bypasses, underscore/2-letter-split/paraphrase/`$`-leetspeak jailbreaks, benign send-receipt/refund FPs; locked down `/api/sessions*` behind timing-safe `ADMIN_API_TOKEN` Bearer auth with no wildcard CORS; flipped `DEFAULT_CALLER_VERIFIED=false` (fail-closed); closed single-key `#` DTMF bypass in favor of configured 4–12 digit PIN + 3-attempt lockout | PASS |
| 105-Scenario & 25-Call Stress Benchmark | `npm run stress:bench` — `55/55` adversarial blocked (`100%`), `0/50` benign FP (`0%`), `25/25` concurrent signed WS calls (`25/25` protocol compliant, `25/25` valid SHA-256 chains, `25/25` zero raw PII). Fresh loopback RTTs: ConversationRelay prompt P50 `33.63 ms` / P95 `42.84 ms` / **P99 `42.86 ms`**; Media Streams `clear` P50 `1.97 ms` / P95 `6.19 ms` / **P99 `6.27 ms`** (+ `60 ms` 3-frame VAD window ≈ `66.3 ms` E2E vs `500 ms` budget); `SIGTERM` drain `6.8 ms` (`ExitCode 0`, `5/5` WS `1001`) | PASS |
| Offline Twilio Binder Dry-Run | `npm run twilio:dry-run` — `verdict: "PASS"` (signed TwiML, strict ConversationRelay & Media Streams handshakes, Bearer-authenticated ledger check) | PASS |
| Secret & Path Hygiene | `gitleaks detect` (`0` leaks in git & working tree), `0` local developer home-directory paths, scratch `DEVPOST_*.md` files ignored and removed | PASS |

---

## 2. External-Account Prerequisites Still Required Before January 25, 2027 Submission

Both items below require external accounts/credentials (not executed during offline local hardening) and MUST be completed before publishing the final Devpost entry:

### Prerequisite A — Active Dialable E.164 Twilio Phone Number (Official Rules Section 4)
1. Provision or activate an E.164 Twilio Voice phone number (via the hackathon Twilio promo code or active Twilio account).
2. Redeploy the updated hardened container image (`src/server/`) to Cloud Run with live secrets set strictly via environment/Secret Manager (never committed to git):
   ```bash
   gcloud run deploy voiceguard-relay \
     --project="<YOUR_GCP_PROJECT_ID>" \
     --region=us-central1 \
     --source=. \
     --allow-unauthenticated \
     --min-instances=0 \
     --max-instances=2 \
     --timeout=3600 \
     --set-env-vars="PUBLIC_PROTOCOL=wss,VERIFY_TWILIO_SIGNATURE=true,DEFAULT_CALLER_VERIFIED=false,TWILIO_AUTH_TOKEN=${TWILIO_AUTH_TOKEN},ADMIN_API_TOKEN=${ADMIN_API_TOKEN},CALLER_VERIFICATION_PIN=${CALLER_VERIFICATION_PIN}"
   ```
3. Bind the Twilio phone number Voice webhook and verify live signed TwiML + WSS ConversationRelay & Media Streams + SHA-256 receipt integrity:
   ```bash
   TWILIO_ACCOUNT_SID="${TWILIO_ACCOUNT_SID}" \
   TWILIO_AUTH_TOKEN="${TWILIO_AUTH_TOKEN}" \
   ADMIN_API_TOKEN="${ADMIN_API_TOKEN}" \
   TWILIO_PHONE_NUMBER="${TWILIO_PHONE_NUMBER}" \
     node scripts/bind_and_verify_twilio.mjs --receipt-out tmp/twilio-live-bind-receipt.json
   ```
4. Place a live PSTN call to `${TWILIO_PHONE_NUMBER}` to verify real Twilio ConversationRelay audio, barge-in interruption, and audit ledger verification, then paste the dialable E.164 number into the Devpost submission form.

### Prerequisite B — Real LLM API Key Integration for Track 1 (The Voice AI Agent)
1. Currently, `src/core/relaySession.ts` routes utterances using the zero-key deterministic `interpretCallerUtterance()` engine so local CI, GitHub Pages, and offline smoke tests run with `$0` spend and zero external credentials.
2. Before final Track 1 judging, connect a live LLM provider (e.g., Gemini, OpenAI, or Anthropic function-calling adapter configured via environment API key) upstream of `PolicyFirewall.evaluate()` so open-ended spoken caller questions receive real conversational responses while every tool call continues to pass through VoiceGuard's fail-closed policy firewall, PII redactor, epoch fencer, and SHA-256 audit ledger (with deterministic fallback preserved when no API key is configured).

### Post-Merge Deployment Sync
- Push clean local commits to `origin/main`, rebuild/publish GitHub Pages (`gh-pages`), and confirm the live Cloud Run service revision serves the hardened code prior to submission.
