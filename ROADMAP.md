# Ethereal Reborn — Roadmap

Living checklist for future work. Completed items are listed for reference.

## Completed

- [x] Rooms with live chat, per-post images/fonts, formatting HTML in posts
- [x] Character editor: sheets, macros, multi-image lists with defaults, live preview
- [x] Room landing pages, presence/heartbeat, chatter counts, Who's-On privacy tiers
- [x] Realm editor: template/macro system for post layout, chatbox, divider, splash
  (defaults pre-filled; clearing restores stock)
- [x] Bots: LM Studio-powered NPCs — prompts, styles, Send To addressing, FIFO
  queue, cooldowns, entrance posts (room-bound, toggleable), heartbeats,
  per-bot max tokens/temperature, import/export
- [x] Character & bot import/export (JSON, images included)
- [x] Pull-based client model (server-rendered posts and chat pane on demand;
  no client pushes)
- [x] Admin panel: dashboard, post stats, user stats, realm manager, bot manager
- [x] Persistence: WAL mode, persisted secret key, remember-me sessions
- [x] Smoke test suite (`python tests/smoke.py`)

## Planned — next up

- [x] **Video support** — WebM/MP4 uploads in the Gallery (50 MB cap),
  `<video>` rendering in posts/character preview following image rules
  (360px cap), site-wide toggle (Admin → Site Settings) + per-realm toggle,
  playback attribute toggles (controls/autoplay/muted/loop) at site and
  realm level (new realms inherit site defaults), one-at-a-time playback
  option (videos pause when scrolled off-screen or when another plays),
  gallery rework (5-per-row
  grid, uniform cell heights, media scaled to fit, 6 sort buttons)

- [x] **Chat log memory management** — nightly purge, owner-configured
  retention (1 day–10 years, blank = forever), client buffer cap with
  reconnect tail (5 posts within 30 minutes), worker error logging
- [ ] **Automated backups** — scheduled `backup.bat`/task: zip `data\` +
  `uploads\` (+ `archives\`) with dated filenames, keep last N
- [ ] **Service-mode startup** — run as a Windows service (NSSM or Task
  Scheduler at boot) so the site survives logout/reboot without a console

## Planned — for public/VPS deployment

- [x] **Core hardening** — 10 MB upload cap, login rate limiting (5 failures
  → 15-min lockout per address), registration approval toggle (pending
  accounts can't log in), configurable LM Studio endpoint (Site Settings)
- [x] **Linux launcher** — `run.sh` (venv + dependency install + start)
- [ ] **HTTPS** — reverse proxy (Caddy recommended: auto-HTTPS, 2-line config)
  in front of the app; app itself stays HTTP on localhost
- [ ] **TOTP 2FA** — built-in but **default OFF**, per-account opt-in:
  enrollment QR, ±1 time-window login step, one-time recovery codes at
  enrollment (essential — lost phone = lockout otherwise)
- [ ] **CSRF tokens** — belt-and-suspenders (SameSite=Lax already blocks
  most cross-site POSTs)

## Deferred / someday

- [ ] Message boards (original `board.pl` feature set)
- [ ] Internal mail (`mail.pl`)
- [ ] Weblogs (`weblog.pl`)
- [ ] Post history archive/prune tools per room
- [ ] Room-level mod tools (kick/mute)