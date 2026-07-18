#!/usr/bin/env bash
# Start (or stop) every bundled demo target.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$HERE/.." && pwd)"
PID_FILE="$HERE/.pids"
LOG_DIR="$HERE/.logs"

# Resolve PYTHON: use $PYTHON if set, else the project's .venv, else python3.
if [[ -n "${PYTHON:-}" ]]; then
  case "$PYTHON" in
    /*) PY="$PYTHON" ;;
    *)  PY="$PROJECT_ROOT/$PYTHON" ;;
  esac
elif [[ -x "$PROJECT_ROOT/.venv/bin/python" ]]; then
  PY="$PROJECT_ROOT/.venv/bin/python"
else
  PY="python3"
fi

APPS=(
  "vulnerable_api:5555"
  "vulnerable_bank:5556"
  "vulnerable_ecommerce:5557"
  "vulnerable_admin:5558"
  "secure_api:5559"
)

start() {
  mkdir -p "$LOG_DIR"
  : > "$PID_FILE"
  for entry in "${APPS[@]}"; do
    name="${entry%%:*}"
    port="${entry##*:}"
    log="$LOG_DIR/$name.log"
    echo "starting $name on :$port  (log: $log)"
    (cd "$HERE/$name" && "$PY" app.py) >"$log" 2>&1 &
    echo "$!:$name" >> "$PID_FILE"
  done
  sleep 1
  echo
  echo "== demo tokens =="
  for entry in "${APPS[@]}"; do
    name="${entry%%:*}"
    echo "--- $name ---"
    grep -E "^Token|^JWKS" "$LOG_DIR/$name.log" || echo "(no tokens found yet - retry: cat $LOG_DIR/$name.log)"
  done
  echo
  echo "stop with: bash $0 stop"
}

stop() {
  if [[ ! -f "$PID_FILE" ]]; then
    echo "no PID file at $PID_FILE - nothing to stop"
    return 0
  fi
  while IFS=: read -r pid name; do
    if kill "$pid" 2>/dev/null; then
      echo "stopped $name (pid $pid)"
    fi
  done < "$PID_FILE"
  rm -f "$PID_FILE"
}

case "${1:-start}" in
  start) start ;;
  stop)  stop ;;
  restart) stop; start ;;
  *) echo "usage: $0 [start|stop|restart]"; exit 1 ;;
esac
