# pihole-tracker-badlist

A Pi-hole blocklist (and auto-update script) for **malicious BitTorrent trackers** —
trackers flagged for serving malware/PUA redirects or fake seeds.

## Why this exists

There is no community-maintained DNS blocklist for this category. Threat
intelligence feeds like Hagezi TIF do not cover malicious BitTorrent trackers —
verified empirically: none of the domains below appear in them. The only curated
source is the `blacklist.txt` of
[ngosang/trackerslist](https://github.com/ngosang/trackerslist), which is meant
for torrent tooling, not DNS. This project bridges that gap.

### The incident that motivated it

A stock, hash-verified qBittorrent 5.2.3 on Windows was repeatedly caught by
antivirus requesting:

```
http://www.77bot.cn/assets/libs/fontawesome6.6.0/webfonts/fa-solid-900.woff2
```

Forensics showed:

- The binary was clean (SHA-1 matched the official release).
- No reference to the domain existed anywhere on disk (torrents, fastresume,
  config, RSS) — so the URL could only have arrived in a **network response**.
- Requests recurred every 1–9 minutes while the client ran and stopped when it
  closed — the retry pattern of a failing tracker announce.
- The torrent's tracker list (a typical bulk public-tracker list bundled with a
  repack) contained several disposable trackers, including `tr.highstar.shop` —
  which is on ngosang's blacklist as **"detected by antivirus software"** — and
  `wegkxfcivgx.ydns.eu`, a free dynDNS name pointing at a residential IP,
  already present in DNS blocklists.

Conclusion: a malicious public tracker answered announces with an HTTP redirect
to a PUA domain. Blocking the involved domains at the DNS level (Pi-hole)
stopped the behavior immediately.

## What gets blocked

Two merged sources, deduplicated:

1. **ngosang blacklist, dangerous categories only** — entries tagged
   `detected by antivirus software` and `fake seeds`. Categories such as
   `registered torrents` and `duplicate` are **excluded on purpose**: they
   contain legitimate private/registered trackers (Ubuntu, Debian, Linux Mint,
   archive.org…) that must not be blocked at DNS level.
2. **Local findings** — domains identified in your own incident response,
   kept in the `LOCAL_BLOCK` array inside the script.

## Install (Pi-hole v6, tested on a Debian LXC)

```bash
# 1. Script
sudo cp update-tracker-badlist.sh /usr/local/bin/
sudo chmod +x /usr/local/bin/update-tracker-badlist.sh

# 2. Weekly cron (Mondays 04:00)
sudo cp tracker-badlist.cron /etc/cron.d/tracker-badlist

# 3. First run — generates /etc/pihole/tracker-badlist.txt and reloads gravity
sudo /usr/local/bin/update-tracker-badlist.sh
```

Then register the file as a local adlist (one-time step):

- **Web UI**: Lists → Address: `file:///etc/pihole/tracker-badlist.txt` →
  Type: *Block* → Add → Tools → Update Gravity.
- **CLI**:

```bash
pihole-FTL sqlite3 /etc/pihole/gravity.db \
  "INSERT INTO adlist (address, enabled, comment) VALUES ('file:///etc/pihole/tracker-badlist.txt', 1, 'malicious BitTorrent trackers');"
pihole -g
```

### Verify

```bash
pihole -q tr.highstar.shop
# Expected: found in file:///etc/pihole/tracker-badlist.txt (block)

nslookup tr.highstar.shop <your-pihole-ip>
# Expected: 0.0.0.0
```

## Adding your own findings

Edit the `LOCAL_BLOCK` array in `update-tracker-badlist.sh` (one bare domain
per line — no scheme, no port) and re-run the script. Keeping local findings in
the script makes it the single source of truth; remove any duplicate manual
entries from Pi-hole's domain management to avoid confusion.

## Defense in depth

DNS blocking is one layer. Complementary measures:

- **Client-side**: remove blacklisted trackers from active torrents and from
  any "automatically add trackers" list. Prefer curated lists such as ngosang's
  `trackers_best` over bulk aggregator lists.
- **Torrent sanitization**: strip known-bad trackers (and web seeds) from
  `.torrent` files before adding them — this repo's blocklist file can feed
  such a script directly.
- **Antivirus/EDR**: remains the last line for anything that slips past DNS
  (e.g. magnet links carrying tracker/web-seed URLs, or hardcoded IPs).

## Caveats

- Trackers inside **magnet links** never touch the filesystem; DNS blocking is
  the effective layer for those.
- The script refuses to overwrite the list if the upstream fetch fails or
  returns implausibly few entries, so a transient GitHub outage won't wipe
  your protection.
- Disposable tracker domains rotate quickly; the weekly refresh follows
  ngosang's curation cadence, but your `LOCAL_BLOCK` is what catches the
  freshest ones.

## License

MIT — do whatever helps. The upstream blacklist belongs to
[ngosang/trackerslist](https://github.com/ngosang/trackerslist).
