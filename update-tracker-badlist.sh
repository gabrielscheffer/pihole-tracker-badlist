#!/usr/bin/env bash
#
# update-tracker-badlist.sh
# Generates a Pi-hole compatible blocklist of malicious BitTorrent trackers.
#
# Sources:
#   1. ngosang/trackerslist blacklist.txt — only the dangerous categories
#      ("detected by antivirus software" and "fake seeds"). Categories like
#      "registered torrents" and "duplicate" are legitimate trackers
#      (Ubuntu, Debian, archive.org...) and MUST NOT be blocked at DNS level.
#   2. LOCAL_BLOCK below — domains found through your own incident response.
#
# Install:
#   cp update-tracker-badlist.sh /usr/local/bin/
#   chmod +x /usr/local/bin/update-tracker-badlist.sh
#   cp tracker-badlist.cron /etc/cron.d/tracker-badlist
#   /usr/local/bin/update-tracker-badlist.sh   # first run
#   Then add file:///etc/pihole/tracker-badlist.txt as a Block list in Pi-hole.
#
set -euo pipefail

OUT="/etc/pihole/tracker-badlist.txt"
SRC="https://raw.githubusercontent.com/ngosang/trackerslist/master/blacklist.txt"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

# --- Locally identified malicious/suspicious domains -------------------------
# Add your own findings here. One domain per line, no scheme, no port.
LOCAL_BLOCK=(
  "77bot.cn"                                                # PUA redirect target (AV-flagged)
  "wegkxfcivgx.ydns.eu"                                     # disposable dynDNS tracker, blocklisted
  "ipv4.rer.lol"                                            # dead/disposable tracker
  "aboutbeautifulgallopinghorsesinthegreenpasture.online"   # same server as tr.highstar.shop
)
# ------------------------------------------------------------------------------

# 1. Pull dangerous categories from ngosang blacklist and extract bare domains
if ! curl -sfL "$SRC" \
  | grep -Ei 'antivirus|fake seed' \
  | sed -E 's#^[a-z]+://##; s#[:/].*##' \
  | sort -u > "$TMP"; then
  logger -t tracker-badlist "ERROR: failed to fetch $SRC — keeping previous list"
  exit 1
fi

# Sanity check: refuse to overwrite with an implausibly small result
if [ "$(wc -l < "$TMP")" -lt 3 ]; then
  logger -t tracker-badlist "ERROR: upstream returned <3 domains — keeping previous list"
  exit 1
fi

# 2. Merge local findings
printf '%s\n' "${LOCAL_BLOCK[@]}" >> "$TMP"

# 3. Write atomically, fix permissions, reload gravity
sort -u "$TMP" > "${OUT}.new"
chmod 644 "${OUT}.new"
mv "${OUT}.new" "$OUT"

pihole -g >/dev/null 2>&1

logger -t tracker-badlist "updated: $(wc -l < "$OUT") domains"
echo "tracker-badlist updated: $(wc -l < "$OUT") domains -> $OUT"
