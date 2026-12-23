#!/usr/bin/env bash
set -euo pipefail

APP_NAME="cassocial"
APP_BIN="/usr/local/bin/${APP_NAME}"

export TZ="${TZ:-America/New_York}"
export CONFIG_DIR="${CONFIG_DIR:-/config/${APP_NAME}}"
export DATA_DIR="${DATA_DIR:-/data/${APP_NAME}}"
export CACHE_DIR="${CACHE_DIR:-/data/${APP_NAME}/cache}"
export LOG_DIR="${LOG_DIR:-/data/log/${APP_NAME}}"
export DATABASE_DIR="${DATABASE_DIR:-/data/db/sqlite}"
export BACKUP_DIR="${BACKUP_DIR:-/data/backups/${APP_NAME}}"
export PORT="${PORT:-80}"

LISTEN="${LISTEN:-[::]}"
case "$(printf '%s' "${DEBUG:-false}" | tr '[:upper:]' '[:lower:]')" in
  1|y|t|yes|true|on|ok|enable|enabled|sure|yep|yup|yeah|aye|si|oui|da|hai|affirmative|accept|allow|totally)
    exec "$APP_BIN" --address "$LISTEN" --debug "$@"
    ;;
  *)
    exec "$APP_BIN" --address "$LISTEN" "$@"
    ;;
esac
