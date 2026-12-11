# Ethereal Reborn

A modern Python reimagining of Ethereal Realms v4.3.2 — rooms (realms),
characters (puppets), chat, per-room appearance customization, and a personal
image gallery — designed for a personal nostalgia server on Windows.

Note: This project was made possible with the help of AI tools. Nearly all code was generated or audited by AI, with oversight by a human (some still argue that point.)

## Install & Run (one step)

1. Double-click **`run.bat`**.

That's it. The launcher checks everything for you:

- **Step 1** — looks for Python 3.11+. If it's missing or too old, it opens
  the Python download page and walks you through it, then you run
  `run.bat` again.
- **Step 2** — first run: creates a private Python environment and installs
  the site's dependencies automatically.
- **Step 3** — verifies the site files and notes first-run setup.
- **Steps 4–5** — final checks, starts the site, opens your browser at
  `http://localhost:8000`.

Subsequent runs skip the setup and start instantly.

**Command modes** (run from a console in this folder):

- `run.bat` — install if needed, then start the site
- `run.bat check` — verify the installation without starting the site
- `run.bat stop` — stop a running site
- `run.bat restart` — stop, then start the site again

> Other computers on your network can reach the server at
> `http://<your-pc-ip>:8000`.

## Default admin account

| Login   | Password   |
|---------|------------|
| `admin` | `changeme` |

**Change it immediately:** log in → Admin → change your password (or just
delete/re-register the admin account in a later release).

## Features (Phase 1)

- Register / log in / log out
- Realms (rooms) with genre, rating, optional password
- Live chat with puppet (character) selection, `/me` emotes, `/osd` OOC
- Per-room custom CSS and header image — change each room's look
- Puppets: name, tagline, full description, avatar image
- Personal image gallery; uploads usable as avatars and room headers
- Admin panel: manage realms (create/edit/delete/clear), users, privileges
- Data lives entirely inside this folder (`data/ethereal.db`, `uploads/`)

## Uninstall

- **Remove the app but keep your data:** run `uninstall.bat` (removes the
  virtual environment only).
- **Remove everything:** delete the `ethereal-reborn` folder. That's it —
  nothing is installed system-wide.

## Backup

Copy the whole folder (or just `data\` + `uploads\`) anywhere you like.
To restore, copy it back and run `run.bat`.

## Roadmap (later phases)

- Windows service mode for headless "always on" hosting
- Post history/archive per room, dice rolls, watch lists
- Room-level mods and moderation tools
- Weblogs, galleries per puppet, RSS