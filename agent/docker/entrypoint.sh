#!/usr/bin/env bash
set -euo pipefail

CONTROL_URL="${COMMANDCORE_CONTROL_URL:-https://commandcore.app}"
STATE_PATH="${COMMANDCORE_AGENT_STATE:-/var/lib/commandcore-agent/state.json}"
DEVICE_NAME="${COMMANDCORE_DEVICE_NAME:-$(hostname)}"

mkdir -p "$(dirname "$STATE_PATH")"

if [ "${1:-}" = "capabilities" ] || [ "${1:-}" = "--version" ] || [ "${1:-}" = "status" ]; then
    exec /usr/local/bin/commandcore-agent-rust "$@"
fi

if [ ! -f "$STATE_PATH" ]; then
    echo "[commandcore-agent] No state found at ${STATE_PATH}; starting device-initiated enrollment with ${CONTROL_URL}..."
    echo "[commandcore-agent] Watch these logs for the verification code and approve in Workspace."
    /usr/local/bin/commandcore-agent-rust enroll "$CONTROL_URL" \
        --name "$DEVICE_NAME" \
        --state "$STATE_PATH" \
        --no-connect
fi

exec /usr/local/bin/commandcore-agent-rust run --state "$STATE_PATH"
