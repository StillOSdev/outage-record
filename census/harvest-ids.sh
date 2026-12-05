#!/bin/bash
# Harvest StormCenter instanceId/viewId from a map page's network log.
# Needed for deployments whose map page carries no BOOTSTRAP_CONFIG (ids are
# assembled at runtime) - see the ComEd recovery. Snap chromium cannot write
# to /dev/shm, so everything lives under $HOME.
set -u
OUT="$HOME/tmp/cdp"
mkdir -p "$OUT"
one() {
  local slug="$1" url="$2"
  rm -rf "$OUT/prof-$slug" "$OUT/net-$slug.json"
  timeout 200 /usr/bin/chromium-browser --headless=new --no-sandbox --disable-gpu \
    --user-data-dir="$OUT/prof-$slug" --log-net-log="$OUT/net-$slug.json" \
    --net-log-capture-mode=IncludeSensitive --virtual-time-budget=110000 \
    --screenshot="$OUT/shot-$slug.png" "$url" >/dev/null 2>&1
  # --screenshot is what forces a clean exit; --dump-dom does NOT flush the log.
  # grep -o with a FIXED prefix: grep -oE over a 5MB log exceeds 120s.
  local ids clus
  ids=$(grep -o 'stormcenters/[^/]*/views/[^/"]*' "$OUT/net-$slug.json" 2>/dev/null | sort -u | head -3)
  clus=$(grep -o 'cluster-data/[^"]*' "$OUT/net-$slug.json" 2>/dev/null | sort -u | head -3)
  echo "=== $slug $url"
  [ -n "$ids" ] && echo "$ids" || echo "  NO_STORMCENTER_IDS"
  [ -n "$clus" ] && echo "$clus"
}
one "$1" "$2"
