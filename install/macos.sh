#!/usr/bin/env bash
set -euo pipefail

# CommandCore macOS user-level Agent installer (LaunchAgent, Standard ceiling).
# Does NOT require sudo and does NOT install a privileged LaunchDaemon helper.
# General macOS release signing / notarization / TCC desktop acceptance are
# tracked separately in docs/PLATFORM_SUPPORT.md.

SERVER_ORIGIN="${COMMANDCORE_SERVER_ORIGIN:-https://commandcore.app}"
PREVIEW_RELEASE_BASE="${COMMANDCORE_MACOS_PREVIEW_URL:-https://github.com/bazobehram/commandcore/releases/download/macos-preview}"
LABEL="${COMMANDCORE_LAUNCHD_LABEL:-app.commandcore.agent}"
APP_DIR="${COMMANDCORE_APP_DIR:-$HOME/Library/Application Support/CommandCore}"
BIN_DIR="${APP_DIR}/bin"
BIN_PATH="${BIN_DIR}/commandcore-agent"
STATE_PATH="${COMMANDCORE_STATE_PATH:-${APP_DIR}/device.json}"
LOG_DIR="${COMMANDCORE_LOG_DIR:-$HOME/Library/Logs/CommandCore}"
PLIST_PATH="${COMMANDCORE_PLIST_PATH:-$HOME/Library/LaunchAgents/${LABEL}.plist}"
LOCAL_BINARY=""
USE_PREVIEW=0
DRY_RUN=0
NO_START=0
START_ENROLL=0

usage() {
  cat <<'EOF'
Usage: macos.sh [options]

Options:
  --binary <path>     Install a locally built/verified commandcore-agent binary
  --preview           Download and SHA-256 verify the rolling unsigned macOS preview binary
  --server <origin>   Control plane HTTPS origin (default: https://commandcore.app)
  --label <id>        launchd LaunchAgent label (default: app.commandcore.agent)
  --app-dir <path>    Install root directory (default: ~/Library/Application Support/CommandCore)
  --plist <path>      LaunchAgent plist path
  --no-start          Write files and plist without loading launchctl
  --enroll            Run device-initiated enrollment before starting the LaunchAgent
  --dry-run           Validate arguments and print actions without changing files
  -h, --help          Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --binary)
      LOCAL_BINARY="${2:-}"
      shift 2
      ;;
    --preview)
      USE_PREVIEW=1
      shift
      ;;
    --server)
      SERVER_ORIGIN="${2:-}"
      shift 2
      ;;
    --label)
      LABEL="${2:-}"
      shift 2
      ;;
    --app-dir)
      APP_DIR="${2:-}"
      BIN_DIR="${APP_DIR}/bin"
      BIN_PATH="${BIN_DIR}/commandcore-agent"
      STATE_PATH="${APP_DIR}/device.json"
      shift 2
      ;;
    --plist)
      PLIST_PATH="${2:-}"
      shift 2
      ;;
    --no-start)
      NO_START=1
      shift
      ;;
    --enroll)
      START_ENROLL=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ "$(uname -s)" != "Darwin" ] && [ "$DRY_RUN" -ne 1 ]; then
  echo "ERROR: macos.sh is intended for macOS (Darwin)." >&2
  exit 1
fi

if ! [[ "$LABEL" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "ERROR: Invalid launchd label: $LABEL" >&2
  exit 2
fi

if ! [[ "$SERVER_ORIGIN" =~ ^https://[^[:space:]/]+$ ]] && ! [[ "$SERVER_ORIGIN" =~ ^http://(127\.0\.0\.1|localhost)(:[0-9]+)?$ ]]; then
  echo "ERROR: Server origin must be a bare HTTPS origin (or loopback HTTP for local testing): $SERVER_ORIGIN" >&2
  exit 2
fi

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  arm64|aarch64) ARCH="arm64" ;;
  x86_64|amd64) ARCH="x86_64" ;;
  *)
    echo "ERROR: Unsupported macOS architecture: $ARCH_RAW" >&2
    exit 1
    ;;
esac

if [ -z "$LOCAL_BINARY" ] && [ "$USE_PREVIEW" -ne 1 ]; then
  echo "ERROR: Signed macOS release download feed is not yet published. Pass --preview for the unsigned preview build, or --binary <path>." >&2
  exit 1
fi

if [ "$DRY_RUN" -eq 1 ]; then
  cat <<EOF
DRY_RUN=1
ARCH=${ARCH}
LABEL=${LABEL}
BIN_PATH=${BIN_PATH}
STATE_PATH=${STATE_PATH}
LOG_DIR=${LOG_DIR}
PLIST_PATH=${PLIST_PATH}
SERVER_ORIGIN=${SERVER_ORIGIN}
LOCAL_BINARY=${LOCAL_BINARY}
USE_PREVIEW=${USE_PREVIEW}
PREVIEW_RELEASE_BASE=${PREVIEW_RELEASE_BASE}
NO_START=${NO_START}
START_ENROLL=${START_ENROLL}
EOF
  exit 0
fi

TMP_DL=""
cleanup_tmp() {
  if [ -n "$TMP_DL" ] && [ -d "$TMP_DL" ]; then
    rm -rf "$TMP_DL"
  fi
}
trap cleanup_tmp EXIT

if [ -z "$LOCAL_BINARY" ] && [ "$USE_PREVIEW" -eq 1 ]; then
  TMP_DL="$(mktemp -d)"
  ASSET="commandcore-agent-darwin-${ARCH}"
  echo "Downloading unsigned macOS preview binary (${ASSET})..."
  curl -fsSL "${PREVIEW_RELEASE_BASE}/${ASSET}" -o "${TMP_DL}/${ASSET}"
  curl -fsSL "${PREVIEW_RELEASE_BASE}/SHA256SUMS.txt" -o "${TMP_DL}/SHA256SUMS.txt"
  EXPECTED_SHA="$(awk -v f="${ASSET}" '$2 == f || $2 == ("*" f) { print $1; exit }' "${TMP_DL}/SHA256SUMS.txt")"
  if [ -z "$EXPECTED_SHA" ]; then
    echo "ERROR: Could not find SHA-256 entry for ${ASSET} in SHA256SUMS.txt" >&2
    exit 1
  fi
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DL}/${ASSET}" | awk '{ print $1 }')"
  if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    echo "ERROR: SHA-256 mismatch for ${ASSET} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})" >&2
    exit 1
  fi
  echo "Verified SHA-256: ${ACTUAL_SHA}"
  LOCAL_BINARY="${TMP_DL}/${ASSET}"
fi

if [ ! -f "$LOCAL_BINARY" ]; then
  echo "ERROR: Binary not found: $LOCAL_BINARY" >&2
  exit 1
fi

umask 077
mkdir -p "$BIN_DIR" "$APP_DIR" "$LOG_DIR" "$(dirname "$PLIST_PATH")"
chmod 0700 "$APP_DIR" "$BIN_DIR" "$LOG_DIR"

install -m 0755 "$LOCAL_BINARY" "$BIN_PATH"
if command -v xattr >/dev/null 2>&1; then
  xattr -d com.apple.quarantine "$BIN_PATH" >/dev/null 2>&1 || true
fi

xml_escape() {
  local s="$1"
  s="${s//&/&amp;}"
  s="${s//</&lt;}"
  s="${s//>/&gt;}"
  s="${s//\"/&quot;}"
  printf '%s' "$s"
}

cat > "$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>$(xml_escape "$LABEL")</string>
  <key>ProgramArguments</key>
  <array>
    <string>$(xml_escape "$BIN_PATH")</string>
    <string>run</string>
    <string>--state</string>
    <string>$(xml_escape "$STATE_PATH")</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>WorkingDirectory</key>
  <string>$(xml_escape "$APP_DIR")</string>
  <key>StandardOutPath</key>
  <string>$(xml_escape "${LOG_DIR}/agent.out.log")</string>
  <key>StandardErrorPath</key>
  <string>$(xml_escape "${LOG_DIR}/agent.err.log")</string>
</dict>
</plist>
EOF
chmod 0644 "$PLIST_PATH"

if command -v plutil >/dev/null 2>&1; then
  plutil -lint "$PLIST_PATH"
fi

echo "CommandCore macOS Agent installed (${ARCH})."
echo "Binary: $BIN_PATH"
echo "LaunchAgent: $PLIST_PATH"
echo "Permission ceiling: STANDARD (no privileged LaunchDaemon installed)."

if [ "$START_ENROLL" -eq 1 ]; then
  if [ -f "$STATE_PATH" ]; then
    echo "Existing device state found at $STATE_PATH; skipping re-enrollment."
  else
    "$BIN_PATH" enroll "$SERVER_ORIGIN" --state "$STATE_PATH" --no-connect
  fi
fi

if [ "$NO_START" -eq 0 ] && command -v launchctl >/dev/null 2>&1; then
  DOMAIN="gui/$(id -u)"
  launchctl bootout "${DOMAIN}/${LABEL}" >/dev/null 2>&1 || true
  launchctl bootstrap "$DOMAIN" "$PLIST_PATH"
  echo "LaunchAgent started (${DOMAIN}/${LABEL})."
fi
