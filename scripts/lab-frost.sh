#!/usr/bin/env bash
# Mugen + handler pour VM sur vboxnet0 (C2 https://10.10.10.1:40056/xayah).
set -euo pipefail
MUGEN_ROOT="${MUGEN_ROOT:-$HOME/github/Mugen/Mugen}"
XAYAH_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# Default: stock mugen.yaotl — handler registers External /xayah on startup.
PROFILE="${PROFILE:-$MUGEN_ROOT/profiles/mugen.yaotl}"

export C2_HOST="${C2_HOST:-10.10.10.1}"
export C2_PORT="${C2_PORT:-40056}"
export C2_HTTPS="${C2_HTTPS:-1}"

bash "$XAYAH_ROOT/scripts/build-lab-agent.sh"

if ! pgrep -f "mugen server" >/dev/null 2>&1; then
  echo "[*] Mugen ($PROFILE)..."
  (cd "$MUGEN_ROOT" && ./mugen server --profile "$PROFILE" -v) &
  sleep 2
fi

MUGEN_HOST="${MUGEN_HOST:-127.0.0.1:40056}"
if ! pgrep -f "xayah-handler" >/dev/null 2>&1; then
  echo "[*] Handler..."
  "$XAYAH_ROOT/bin/xayah-handler" \
    -host "$MUGEN_HOST" -path service-endpoint -pass service-password -debug &
fi

echo "[+] Agent: $XAYAH_ROOT/agent/Bin/Xayah.x64.exe"
echo "[+] C2 VM: https://${C2_HOST}:${C2_PORT}/xayah (interface vboxnet0)"