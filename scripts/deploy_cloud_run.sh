#!/usr/bin/env bash
set -euo pipefail

# One-command Google Cloud Run deploy + fail-closed security smoke verifier for VoiceGuard Relay.
# Defaults to --dry-run (safe preview). Pass --execute to deploy and run live smoke assertions.
#
# Required env vars for --execute:
#   TWILIO_AUTH_TOKEN   Twilio webhook signing secret
#   ADMIN_API_TOKEN     Strong random Bearer token for /api/sessions* audit endpoints
#
# Optional env vars / flags:
#   SERVICE_NAME            Cloud Run service name (default: voiceguard-relay)
#   REGION                  GCP region (default: us-central1)
#   GCP_PROJECT             Optional explicit GCP project ID
#   MIN_INSTANCES           Scale-to-zero default is 0 ($0 idle). Set 1 or pass --min-instances=1 for live judging day only.
#   MAX_INSTANCES           Default is 1 so in-memory SHA-256 session receipts stay single-instance consistent.
#   GEMINI_API_KEY          Optional Gemini REST API key (omit for zero-key deterministic mode)
#   OPENAI_API_KEY          Optional OpenAI-compatible API key
#   VOICEGUARD_LLM_BASE_URL Optional custom OpenAI-compatible base URL
#   VOICEGUARD_LLM_MODEL    Optional LLM model override (e.g. gemini-2.5-flash or gpt-4o-mini)

MODE="dry-run"
MIN_INSTANCES="${MIN_INSTANCES:-0}"
MAX_INSTANCES="${MAX_INSTANCES:-1}"

for arg in "$@"; do
  case "$arg" in
    --dry-run) MODE="dry-run" ;;
    --execute) MODE="execute" ;;
    --min-instances=*)
      MIN_INSTANCES="${arg#*=}"
      if [[ ! "${MIN_INSTANCES}" =~ ^[0-9]+$ ]]; then
        echo "Invalid --min-instances value: ${MIN_INSTANCES}" >&2
        exit 2
      fi
      ;;
    --max-instances=*)
      MAX_INSTANCES="${arg#*=}"
      if [[ ! "${MAX_INSTANCES}" =~ ^[1-9][0-9]*$ ]]; then
        echo "Invalid --max-instances value: ${MAX_INSTANCES}" >&2
        exit 2
      fi
      ;;
    -h|--help)
      echo "Usage: $0 [--dry-run | --execute] [--min-instances=0|1] [--max-instances=1]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

SERVICE_NAME="${SERVICE_NAME:-voiceguard-relay}"
REGION="${REGION:-us-central1}"

ENV_PAIRS=(
  "PUBLIC_PROTOCOL=wss"
  "VERIFY_TWILIO_SIGNATURE=true"
  "DEFAULT_CALLER_VERIFIED=false"
  "MAX_MONETARY_AMOUNT=${MAX_MONETARY_AMOUNT:-250}"
)

if [[ -n "${VOICEGUARD_LLM_PROVIDER:-}" ]]; then
  ENV_PAIRS+=("VOICEGUARD_LLM_PROVIDER=${VOICEGUARD_LLM_PROVIDER}")
fi
if [[ -n "${VOICEGUARD_LLM_MODEL:-}" ]]; then
  ENV_PAIRS+=("VOICEGUARD_LLM_MODEL=${VOICEGUARD_LLM_MODEL}")
fi
if [[ -n "${VOICEGUARD_LLM_BASE_URL:-}" ]]; then
  ENV_PAIRS+=("VOICEGUARD_LLM_BASE_URL=${VOICEGUARD_LLM_BASE_URL}")
fi
if [[ -n "${VOICEGUARD_LLM_TIMEOUT_MS:-}" ]]; then
  ENV_PAIRS+=("VOICEGUARD_LLM_TIMEOUT_MS=${VOICEGUARD_LLM_TIMEOUT_MS}")
fi

if [[ "$MODE" == "dry-run" ]]; then
  SAFE_ENV_STR=$(IFS=','; echo "${ENV_PAIRS[*]},TWILIO_AUTH_TOKEN=<REDACTED>,ADMIN_API_TOKEN=<REDACTED>")
  if [[ -n "${GEMINI_API_KEY:-}" ]]; then
    SAFE_ENV_STR="${SAFE_ENV_STR},GEMINI_API_KEY=<REDACTED>"
  fi
  if [[ -n "${OPENAI_API_KEY:-}" ]]; then
    SAFE_ENV_STR="${SAFE_ENV_STR},OPENAI_API_KEY=<REDACTED>"
  fi
  echo "[DRY-RUN] Would run pre-deploy build & test checks:"
  echo "  npm run typecheck && npm test && npm run build:server && npm run build"
  echo "[DRY-RUN] Would deploy Cloud Run service '${SERVICE_NAME}' in '${REGION}':"
  echo "  gcloud run deploy ${SERVICE_NAME} --source=. --region=${REGION} --allow-unauthenticated --min-instances=${MIN_INSTANCES} --max-instances=${MAX_INSTANCES} --timeout=3600 --set-env-vars=\"${SAFE_ENV_STR}\""
  echo "[DRY-RUN] Would smoke-verify deployed URL:"
  echo "  GET  <URL>/health             -> HTTP 200"
  echo "  POST <URL>/twiml/voice        -> HTTP 403 (unsigned request rejected)"
  echo "  GET  <URL>/api/sessions       -> HTTP 401 (unauthenticated audit API rejected)"
  echo "  GET  <URL>/api/sessions (auth)-> HTTP 200 (Bearer ADMIN_API_TOKEN accepted)"
  exit 0
fi

: "${TWILIO_AUTH_TOKEN:?TWILIO_AUTH_TOKEN is required for --execute}"
: "${ADMIN_API_TOKEN:?ADMIN_API_TOKEN is required for --execute}"

ENV_PAIRS+=("TWILIO_AUTH_TOKEN=${TWILIO_AUTH_TOKEN}")
ENV_PAIRS+=("ADMIN_API_TOKEN=${ADMIN_API_TOKEN}")
if [[ -n "${GEMINI_API_KEY:-}" ]]; then
  ENV_PAIRS+=("GEMINI_API_KEY=${GEMINI_API_KEY}")
fi
if [[ -n "${OPENAI_API_KEY:-}" ]]; then
  ENV_PAIRS+=("OPENAI_API_KEY=${OPENAI_API_KEY}")
fi
ENV_STR=$(IFS=','; echo "${ENV_PAIRS[*]}")

echo "[1/3] Running local pre-deploy verification..."
npm run typecheck
npm test
npm run build:server

echo "[2/3] Deploying '${SERVICE_NAME}' to Cloud Run (${REGION})..."
GCLOUD_ARGS=(
  run deploy "${SERVICE_NAME}"
  --source=.
  --region="${REGION}"
  --allow-unauthenticated
  --min-instances="${MIN_INSTANCES}"
  --max-instances="${MAX_INSTANCES}"
  --timeout=3600
  --set-env-vars="${ENV_STR}"
)
if [[ -n "${GCP_PROJECT:-}" ]]; then
  GCLOUD_ARGS+=(--project="${GCP_PROJECT}")
fi
gcloud "${GCLOUD_ARGS[@]}"

DESCRIBE_ARGS=(run services describe "${SERVICE_NAME}" --region="${REGION}" --format='value(status.url)')
if [[ -n "${GCP_PROJECT:-}" ]]; then
  DESCRIBE_ARGS+=(--project="${GCP_PROJECT}")
fi
SERVICE_URL=$(gcloud "${DESCRIBE_ARGS[@]}")
echo "Deployed service URL: ${SERVICE_URL}"

echo "[3/3] Running post-deploy fail-closed smoke checks..."
HEALTH_CODE=$(curl -sS -o /dev/null -w '%{http_code}' "${SERVICE_URL}/health")
UNSIGNED_TWIML_CODE=$(curl -sS -o /dev/null -w '%{http_code}' -X POST -d 'CallSid=CA00000000000000000000000000000001' "${SERVICE_URL}/twiml/voice")
UNAUTH_SESSIONS_CODE=$(curl -sS -o /dev/null -w '%{http_code}' "${SERVICE_URL}/api/sessions")
AUTH_SESSIONS_CODE=$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${ADMIN_API_TOKEN}" "${SERVICE_URL}/api/sessions")

echo "  GET  /health               -> ${HEALTH_CODE} (expected 200)"
echo "  POST /twiml/voice unsigned -> ${UNSIGNED_TWIML_CODE} (expected 403)"
echo "  GET  /api/sessions unauth  -> ${UNAUTH_SESSIONS_CODE} (expected 401)"
echo "  GET  /api/sessions bearer  -> ${AUTH_SESSIONS_CODE} (expected 200)"

if [[ "${HEALTH_CODE}" != "200" || "${UNSIGNED_TWIML_CODE}" != "403" || "${UNAUTH_SESSIONS_CODE}" != "401" || "${AUTH_SESSIONS_CODE}" != "200" ]]; then
  echo "SMOKE VERIFICATION FAILED!" >&2
  exit 1
fi

echo "ALL CLOUD RUN SMOKE CHECKS PASSED."
