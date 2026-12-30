#!/usr/bin/env bash
# Holt den offiziellen CISA-KEV-Feed und legt ihn atomar lokal ab.
# Bei Fehler bleibt die alte Datei stehen (Dienst laeuft weiter).
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="$DIR/data"
OUT="$DATA_DIR/known_exploited_vulnerabilities.json"
TMP="$DATA_DIR/.kev.tmp.$$"
LOG="$DATA_DIR/update.log"
URL="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

mkdir -p "$DATA_DIR"
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }

cleanup() { rm -f "$TMP"; }
trap cleanup EXIT

if ! curl -fsS -m 120 -A "proliant-kev-updater" "$URL" -o "$TMP"; then
  echo "$(ts) FEHLER: Download fehlgeschlagen, alte Datei bleibt" >> "$LOG"
  exit 1
fi

# JSON validieren und Eckdaten ziehen, bevor wir die alte Datei ersetzen.
read -r VER CNT < <(python3 -I -c '
import json,sys
d=json.load(open(sys.argv[1]))
v=d.get("vulnerabilities")
assert isinstance(v,list) and len(v)>100, "zu wenige Eintraege"
print(d.get("catalogVersion","?"), len(v))
' "$TMP") || { echo "$(ts) FEHLER: JSON ungueltig, alte Datei bleibt" >> "$LOG"; exit 1; }

[ -f "$OUT" ] && cp -f "$OUT" "$OUT.prev"
mv -f "$TMP" "$OUT"
echo "$(ts) OK: version=$VER eintraege=$CNT" >> "$LOG"
