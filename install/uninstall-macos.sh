#!/usr/bin/env bash
set -euo pipefail

# CommandCore macOS user-level Agent uninstaller.
# Removes the LaunchAgent plist and installed binary.
# Pass --complete to also delete local state/identity and logs.

LABEL="${COMMANDCORE_LAUNCHD_LABEL:-app.commandcore.agent}"
APP_DIR="${COMMANDCORE_APP_DIR:-$HOME/Library/Application Support/CommandCore}"
BIN_PATH="${APP_DIR}/bin/commandcore-agent"
LOG_DIR="${COMMANDCORE_LOG_DIR:-$HOME/Library/Logs/CommandCore}"
PLIST_PATH="${COMMANDCORE_PLIST_PATH:-$HOME/Library/LaunchAgents/${LABEL}.plist}"
COMPLETE=0
DRY_RUN=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --label)
      LABEL="${2:-}"
      shift 2
      ;;
    --app-dir)
      APP_DIR="${2:-}"
      BIN_PATH="${APP_DIR}/bin/commandcore-agent"
      shift 2
      ;;
    --plist)
      PLIST_PATH="${2:-}"
      shift 2
      ;;
    --complete)
      COMPLETE=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      echo "Usage: uninstall-macos.sh [--label <id>] [--app-dir <path>] [--plist <path>] [--complete] [--dry-run]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [ "$DRY_RUN" -eq 1 ]; then
  echo "DRY_RUN=1 LABEL=${LABEL} PLIST_PATH=${PLIST_PATH} BIN_PATH=${BIN_PATH} APP_DIR=${APP_DIR} COMPLETE=${COMPLETE}"
  exit 0
fi

if command -v launchctl >/dev/null 2>&1; then
  DOMAIN="gui/$(id -u)"
  launchctl bootout "${DOMAIN}/${LABEL}" >/dev/null 2>&1 || true
fi

rm -f "$PLIST_PATH" "$BIN_PATH"
rmdir "${APP_DIR}/bin" >/dev/null 2>&1 || true

if [ "$COMPLETE" -eq 1 ]; then
  rm -rf "$APP_DIR" "$LOG_DIR"
  echo "CommandCore macOS Agent completely removed (including local identity and logs)."
else
  echo "CommandCore macOS Agent stopped and removed (local identity preserved in $APP_DIR)."
fi
