#!/usr/bin/env bash
# Démarre Mugen (teamserver) + le handler Xayah pour les tests d’intégration côté Linux.
set -euo pipefail

MUGEN_ROOT="${MUGEN_ROOT:-$HOME/github/Mugen/Mugen}"
XAYAH_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

MUGEN_HOST="${MUGEN_HOST:-127.0.0.1:40056}"
MUGEN_PATH="${MUGEN_PATH:-service-endpoint}"
MUGEN_PASS="${MUGEN_PASS:-service-password}"

if [[ ! -x "$MUGEN_ROOT/mugen" ]]; then
  echo "Mugen introuvable: $MUGEN_ROOT/mugen" >&2
  exit 1
fi

if ! pgrep -f "mugen server.*mugen.yaotl" >/dev/null 2>&1; then
  echo "[*] Teamserver Mugen..."
  (cd "$MUGEN_ROOT" && ./mugen server --profile ./profiles/mugen.yaotl -v) &
  sleep 2
fi

if ! pgrep -f "xayah-handler.*$MUGEN_PATH" >/dev/null 2>&1; then
  echo "[*] Handler Xayah..."
  "$XAYAH_ROOT/bin/xayah-handler" \
    -host "$MUGEN_HOST" \
    -path "$MUGEN_PATH" \
    -pass "$MUGEN_PASS" \
    ${DEBUG:+ -debug} &
  sleep 1
fi

echo "[+] Teamserver: wss://$MUGEN_HOST"
echo "[+] Service:    wss://$MUGEN_HOST/$MUGEN_PATH"
echo "[+] Handler:    agent Xayah enregistré (vérifie les logs)"
echo ""
echo "Côté Mugen client: listener External C2 / HTTP vers le handler, URI /xayah, port 8080."
echo "Côté Windows: agent avec Host/Port alignés sur ce listener, puis loader local."