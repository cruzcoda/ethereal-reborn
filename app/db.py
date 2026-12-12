"""Ethereal Reborn - database layer (SQLite)."""
import os
import sqlite3
import hashlib
import secrets
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent
DB_PATH = APP_DIR / "data" / "ethereal.db"
UPLOAD_DIR = APP_DIR / "uploads"
ARCHIVE_DIR = APP_DIR / "archives"
UPLOAD_DIR.mkdir(exist_ok=True)
ARCHIVE_DIR.mkdir(exist_ok=True)
DB_PATH.parent.mkdir(exist_ok=True)


def get_setting(key: str, default: str = "") -> str:
    """Site-level setting (settings table). Creates the table lazily."""
    con = get_db()
    try:
        row = con.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default
    except sqlite3.OperationalError:
        return default
    finally:
        con.close()


def set_setting(key: str, value: str):
    con = get_db()
    con.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    con.execute("INSERT INTO settings (key, value) VALUES (?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))
    con.commit()
    con.close()


def get_db() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 10000")
    return con


def enable_wal():
    """Write-Ahead Logging lets readers and writers coexist without
    'database is locked' errors when the bot worker and web requests overlap."""
    con = get_db()
    con.execute("PRAGMA journal_mode = WAL")
    con.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS puppeteer (
    login         TEXT PRIMARY KEY,          -- account handle
    name          TEXT NOT NULL,             -- display name
    email         TEXT,
    password_hash TEXT NOT NULL,
    default_puppet TEXT DEFAULT '',           -- account's default character
    privs         TEXT NOT NULL DEFAULT 'user',  -- user / mod / admin
    created       TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS realm (
    name          TEXT PRIMARY KEY,          -- room name
    description   TEXT DEFAULT '',
    genre         TEXT NOT NULL DEFAULT 'General',
    rating        TEXT NOT NULL DEFAULT 'PG',
    password      TEXT,                      -- NULL = public room
    css           TEXT DEFAULT '',           -- per-room custom stylesheet
    chat_css      TEXT DEFAULT '',           -- custom stylesheet for the chat pane
    chat_html     TEXT DEFAULT '',           -- custom HTML injected into the chat pane
    font_colors   TEXT DEFAULT 'Default=#d8d8ea,Red=#ff6b6b,Gold=#ffd166,Green=#7ee787,Sky=#6fc3c9,Violet=#9d7bd8,Rose=#f39ac0',
    font_faces    TEXT DEFAULT 'Georgia=Georgia,serif,Verdana=Verdana,sans-serif,Arial=Arial,sans-serif,Times New Roman=Times New Roman,serif,Courier New=Courier New,monospace,Comic Sans MS=Comic Sans MS,cursive',
    font_sizes    TEXT DEFAULT 'Small=.85em,Normal=1em,Large=1.2em,Huge=1.5em',
    splash_html   TEXT DEFAULT '',           -- owner-customized landing page content,
    splitter_html TEXT DEFAULT '',           -- HTML divider shown between panes
    post_template TEXT DEFAULT '',           -- per-post layout template (macro-driven)
    tpl_version   INTEGER DEFAULT 0,         -- bumped on save; frames reload on change
    owner         TEXT DEFAULT '',           -- user credited with the room
    videos_enabled INTEGER DEFAULT 1,        -- allow video posts/images in this realm
    video_controls INTEGER DEFAULT 1,        -- show playback controls on <video>
    video_autoplay INTEGER DEFAULT 0,        -- autoplay videos
    video_muted INTEGER DEFAULT 1,           -- mute videos
    video_loop INTEGER DEFAULT 0,            -- loop videos
    video_solo INTEGER DEFAULT 0,            -- only one video plays at a time
    header_image  TEXT DEFAULT '',
    banner        TEXT DEFAULT '',           -- banner text shown atop posts
    created       TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS puppet (
    name          TEXT NOT NULL,
    owner         TEXT NOT NULL REFERENCES puppeteer(login) ON DELETE CASCADE,
    tagline       TEXT DEFAULT '',
    description   TEXT DEFAULT '',           -- long character description
    avatar        TEXT DEFAULT '',           -- gallery image path
    assoc         TEXT DEFAULT '',           -- puppet group (the original's Associations)
    PRIMARY KEY (name, owner)
);

CREATE TABLE IF NOT EXISTS puppet_groups (
    owner         TEXT NOT NULL REFERENCES puppeteer(login) ON DELETE CASCADE,
    name          TEXT NOT NULL,             -- FIFO order = rowid
    PRIMARY KEY (owner, name)
);

CREATE TABLE IF NOT EXISTS puppet_image (
    owner      TEXT NOT NULL,               -- puppeteer login
    puppet     TEXT NOT NULL,               -- character name
    filename   TEXT NOT NULL,               -- gallery path (login/file.png)
    is_default INTEGER DEFAULT 0,
    -- FIFO order is insertion order (rowid); default marked separately
    PRIMARY KEY (owner, puppet, filename)
);

CREATE TABLE IF NOT EXISTS post (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    realm         TEXT NOT NULL REFERENCES realm(name)
                  ON DELETE CASCADE ON UPDATE CASCADE,
    puppet        TEXT,                      -- character name (NULL = system)
    puppeteer     TEXT,                      -- who posted it
    class         TEXT NOT NULL DEFAULT 'general',  -- general/emote/system
    body          TEXT NOT NULL,
    color         TEXT DEFAULT '',           -- inline font color for this post
    face          TEXT DEFAULT '',           -- inline font family
    size          TEXT DEFAULT '',           -- inline font size
    image         TEXT DEFAULT '',           -- character image chosen at post time
    timestamp     TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS bot (
    login        TEXT PRIMARY KEY,             -- bot's account (privs='bot')
    puppet       TEXT NOT NULL,                -- character it speaks as
    realm        TEXT NOT NULL,                -- room it watches
    system_prompt TEXT DEFAULT '',             -- guidance / persona / rules
    style        TEXT DEFAULT '',              -- post style instructions
    trigger_mode TEXT DEFAULT 'all',           -- all posts, or only when addressed
    cooldown     INTEGER DEFAULT 30,           -- minimum seconds between replies
    entrances    TEXT DEFAULT '',              -- pre-written entrance posts (blank-line separated)
    entrances_enabled INTEGER DEFAULT 1,       -- post an entrance on join?
    model        TEXT DEFAULT '',              -- LM Studio model id (blank = loaded)
    max_tokens   INTEGER DEFAULT 600,          -- per-reply generation budget
    temperature  REAL DEFAULT 0.9,
    enabled      INTEGER DEFAULT 0,
    last_id      INTEGER DEFAULT 0,            -- last post id it has seen
    last_reply   TEXT DEFAULT ''               -- timestamp of last LLM reply
);

CREATE TABLE IF NOT EXISTS presence (
    login      TEXT NOT NULL,                  -- account
    puppet     TEXT NOT NULL DEFAULT '',       -- character they're playing
    realm      TEXT NOT NULL,
    last_seen  TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (login, puppet)                -- one row per character in use,
                                               -- so switching characters fills
                                               -- the room's Who's-On list
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gallery (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    owner    TEXT NOT NULL REFERENCES puppeteer(login) ON DELETE CASCADE,
    filename TEXT NOT NULL,
    caption  TEXT DEFAULT '',
    uploaded TEXT NOT NULL DEFAULT (datetime('now'))
);
"""


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.scrypt(password.encode(), salt=salt.encode(), n=2**14, r=8, p=1)
    return f"scrypt${salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, salt, hexdigest = stored.split("$")
    except ValueError:
        return False
    if algo != "scrypt":
        return False
    digest = hashlib.scrypt(password.encode(), salt=salt.encode(), n=2**14, r=8, p=1)
    return secrets.compare_digest(digest.hex(), hexdigest)


def load_or_create_secret() -> str:
    """Persistent signing key so remember-me tokens survive server restarts."""
    key_file = DB_PATH.parent / "secret.key"
    if key_file.exists():
        return key_file.read_text().strip()
    key = secrets.token_hex(32)
    key_file.write_text(key)
    return key


def init_db():
    con = get_db()
    # Presence is ephemeral (few minutes of TTL) — drop it before the schema
    # runs so schema changes apply on startup without migration ceremony.
    con.execute("DROP TABLE IF EXISTS presence")
    con.executescript(SCHEMA)
    # Lightweight column migrations for pre-existing databases.
    realm_cols = {r[1] for r in con.execute("PRAGMA table_info(realm)").fetchall()}
    for col, ddl in (("chat_css", "ALTER TABLE realm ADD COLUMN chat_css TEXT DEFAULT ''"),
                     ("chat_html", "ALTER TABLE realm ADD COLUMN chat_html TEXT DEFAULT ''"),
                     ("font_colors", "ALTER TABLE realm ADD COLUMN font_colors TEXT DEFAULT ''"),
                     ("font_faces", "ALTER TABLE realm ADD COLUMN font_faces TEXT DEFAULT ''"),
                     ("font_sizes", "ALTER TABLE realm ADD COLUMN font_sizes TEXT DEFAULT ''"),
                     ("splash_html", "ALTER TABLE realm ADD COLUMN splash_html TEXT DEFAULT ''"),
                     ("splitter_html", "ALTER TABLE realm ADD COLUMN splitter_html TEXT DEFAULT ''"),
                     ("post_template", "ALTER TABLE realm ADD COLUMN post_template TEXT DEFAULT ''"),
                     ("tpl_version", "ALTER TABLE realm ADD COLUMN tpl_version INTEGER DEFAULT 0"),
                     ("owner", "ALTER TABLE realm ADD COLUMN owner TEXT DEFAULT ''"),
                     ("videos_enabled", "ALTER TABLE realm ADD COLUMN videos_enabled INTEGER DEFAULT 1"),
                     ("video_controls", "ALTER TABLE realm ADD COLUMN video_controls INTEGER DEFAULT 1"),
                     ("video_autoplay", "ALTER TABLE realm ADD COLUMN video_autoplay INTEGER DEFAULT 0"),
                     ("video_muted", "ALTER TABLE realm ADD COLUMN video_muted INTEGER DEFAULT 1"),
                     ("video_loop", "ALTER TABLE realm ADD COLUMN video_loop INTEGER DEFAULT 0"),
                     ("video_solo", "ALTER TABLE realm ADD COLUMN video_solo INTEGER DEFAULT 0"),
                     ("post_color", "ALTER TABLE post ADD COLUMN color TEXT DEFAULT ''"),
                     ("post_face", "ALTER TABLE post ADD COLUMN face TEXT DEFAULT ''"),
                     ("post_size", "ALTER TABLE post ADD COLUMN size TEXT DEFAULT ''")):
        if col not in realm_cols and not col.startswith("post_"):
            con.execute(ddl)
    pup_cols = {r[1] for r in con.execute("PRAGMA table_info(puppeteer)").fetchall()}
    if "default_puppet" not in pup_cols:
        con.execute("ALTER TABLE puppeteer ADD COLUMN default_puppet TEXT DEFAULT ''")
    post_cols = {r[1] for r in con.execute("PRAGMA table_info(post)").fetchall()}
    for col, ddl in (("color", "ALTER TABLE post ADD COLUMN color TEXT DEFAULT ''"),
                     ("face", "ALTER TABLE post ADD COLUMN face TEXT DEFAULT ''"),
                     ("size", "ALTER TABLE post ADD COLUMN size TEXT DEFAULT ''"),
                     ("image", "ALTER TABLE post ADD COLUMN image TEXT DEFAULT ''")):
        if col not in post_cols:
            con.execute(ddl)
    puppet_cols = {r[1] for r in con.execute("PRAGMA table_info(puppet)").fetchall()}
    if "assoc" not in puppet_cols:
        con.execute("ALTER TABLE puppet ADD COLUMN assoc TEXT DEFAULT ''")
    # Seed image lists: existing avatars become the default image.
    con.execute(
        "INSERT OR IGNORE INTO puppet_image (owner, puppet, filename, is_default) "
        "SELECT owner, name, avatar, 1 FROM puppet WHERE avatar != ''")
    if "bot" in {r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}:
        bot_cols = {r[1] for r in con.execute("PRAGMA table_info(bot)").fetchall()}
        if "entrances" not in bot_cols:
            con.execute("ALTER TABLE bot ADD COLUMN entrances TEXT DEFAULT ''")
        if "entrances_enabled" not in bot_cols:
            con.execute("ALTER TABLE bot ADD COLUMN entrances_enabled INTEGER DEFAULT 1")
        if "last_reply" not in bot_cols:
            con.execute("ALTER TABLE bot ADD COLUMN last_reply TEXT DEFAULT ''")
        if "max_tokens" not in bot_cols:
            con.execute("ALTER TABLE bot ADD COLUMN max_tokens INTEGER DEFAULT 600")
        if "temperature" not in bot_cols:
            con.execute("ALTER TABLE bot ADD COLUMN temperature REAL DEFAULT 0.9")
    # First-run seed: admin account and a lobby realm. Gated by a settings
    # flag rather than the realm's name, so renaming the lobby never
    # resurrects a duplicate 'Ethereal' room on restart.
    seeded = con.execute(
        "SELECT value FROM settings WHERE key='first_run_seeded'").fetchone()
    if not seeded:
        if not con.execute("SELECT 1 FROM puppeteer WHERE login='admin'").fetchone():
            con.execute(
                "INSERT INTO puppeteer (login, name, email, password_hash, privs) "
                "VALUES ('admin','Administrator','',?,'admin')",
                (hash_password("changeme"),),
            )
        if not con.execute("SELECT 1 FROM realm WHERE name='Ethereal'").fetchone():
            con.execute(
                "INSERT INTO realm (name, description) VALUES ('Ethereal', "
                "'The main lobby. A place between places.')"
            )
        con.execute("INSERT INTO settings (key, value) VALUES ('first_run_seeded','1')")
    # ---- schema verification: confirm the database is fully current and
    # say so loudly at startup — a silent partial migration is the worst
    # kind of failure (rooms error out with no clue why).
    expected = {
        "puppeteer": ["login", "default_puppet", "privs"],
        "realm": ["name", "css", "chat_css", "chat_html", "post_template",
                  "splitter_html", "splash_html", "tpl_version", "owner"],
        "puppet": ["name", "owner", "tagline", "description", "avatar", "assoc"],
        "post": ["id", "realm", "puppet", "body", "image", "timestamp"],
        "puppet_groups": ["owner", "name"],
        "puppet_image": ["owner", "puppet", "filename", "is_default"],
        "bot": ["login", "puppet", "realm", "entrances", "entrances_enabled",
                "max_tokens", "temperature", "last_reply"],
        "presence": ["login", "puppet", "realm", "last_seen"],
        "gallery": ["id", "owner", "filename", "caption"],
        "settings": ["key", "value"],
    }
    problems = []
    for table, columns in expected.items():
        try:
            cols = {r[1] for r in con.execute(f"PRAGMA table_info({table})").fetchall()}
            if not cols:
                problems.append(f"table '{table}' is missing")
                continue
            for col in columns:
                if col not in cols:
                    problems.append(f"{table}.{col} is missing")
        except Exception as exc:
            problems.append(f"table '{table}' unreadable: {exc}")
    if problems:
        print("[db] !! SCHEMA PROBLEMS DETECTED — the database may be from an "
              "older version or corrupted:")
        for problem in problems:
            print("[db]   - " + problem)
        print("[db] !! If rooms error out, stop the server, back up data\\ and "
              "uploads\\, then delete data\\ethereal.db and restart (a fresh "
              "database will be created — re-import characters via Puppets > Import).")
    else:
        print("[db] schema verified: all tables and columns present")
    con.commit()
    con.close()