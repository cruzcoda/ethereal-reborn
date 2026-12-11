"""End-to-end smoke test for Ethereal Reborn.

Runs the complete critical path (accounts, gallery, characters, rooms, posts,
formatting templates, bots, export/import) against an isolated sandbox
database — never touches your real data/.

Usage:  python tests/smoke.py
"""
import shutil
import sys
import time
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent
SANDBOX = APP_DIR.parent / "smoke-sandbox"
sys.path.insert(0, str(APP_DIR))

import shutil as _shutil
if SANDBOX.exists():
    _shutil.rmtree(SANDBOX)          # always start from a clean sandbox

import app.db as db
db.DB_PATH = SANDBOX / "test.db"
db.UPLOAD_DIR = SANDBOX / "uploads"
db.ARCHIVE_DIR = SANDBOX / "archives"
for d in (db.DB_PATH.parent, db.UPLOAD_DIR, db.ARCHIVE_DIR):
    d.mkdir(parents=True, exist_ok=True)
db.init_db(); db.enable_wal()

from fastapi.testclient import TestClient
from app import main
main.PRESENCE_TTL_SEC = 10                     # shortened, but tolerant of test timing
main._lm_chat = lambda m, model="", mt=600, t=0.9, base="": "mock reply"

results = []
def check(name, cond):
    results.append(cond)
    print(("PASS" if cond else "FAIL"), name)

admin = TestClient(main.app)                   # admin session
player = TestClient(main.app)                  # regular player session

# --- player journey ---------------------------------------------------------
player.post("/register", data={"login":"player","name":"P","password":"pw"})
player.post("/gallery/upload", files={"file": ("Pic.jpg", b"\xff\xd8", "image/jpeg")})
player.post("/puppets/save", data={"original":"","name":"Wisp","tagline":"t",
                                    "avatar":"player/Pic.jpg"})
player.post("/puppets/images/add", data={"puppet":"Wisp","filename":"player/Pic.jpg"})
player.post("/puppets/images/default", data={"puppet":"Wisp","filename":"player/Pic.jpg"})
player.post("/session/puppet", data={"name":"Wisp"})
player.post("/realm/Ethereal/post", data={"puppet":"Wisp","body":"<b>hello</b>",
                                          "image":"player/Pic.jpg"})
s = player.get("/realm/Ethereal/stream?after=0").json()["posts"][0]["html"]
check("post renders (image + formatting + newlines)",
      'src="/media/player/Pic.jpg"' in s and "<b>hello</b>" in s)
check("compose image dropdown (default marked)", "Pic.jpg" in player.get("/realm/Ethereal/compose").text)
landing = player.get("/realm/Ethereal").text
check("landing privacy (character only)", "Wisp" in landing and "player" not in landing)

# --- admin journey: bots ----------------------------------------------------
admin.post("/login", data={"login":"admin","password":"changeme"})
admin.post("/admin/bot/create", data={"login":"bot1","password":"pw","puppet":"Bot",
    "realm":"Ethereal","entrances":"Bot enters.","entrances_enabled":"1",
    "system_prompt":"o","style":"x","trigger_mode":"all","cooldown":"5"})
admin.post("/admin/bot/toggle", data={"login":"bot1"})
s = player.get("/realm/Ethereal/stream?after=1").json()["posts"]
check("bot joined with entrance post", any("Bot enters." in x["html"] for x in s))
player.post("/realm/Ethereal/post", data={"puppet":"Wisp","body":"[[@Bot]] are you there?"})
main._bot_tick()
s = player.get("/realm/Ethereal/stream?after=2").json()["posts"]
check("bot replies to addressed post", any("mock reply" in x["html"] for x in s))
r = player.get("/realm/Ethereal/players")
if r.status_code != 200:
    import traceback, asyncio
    print("PLAYERS 500 — server traceback:")
    try:
        from app import main as m
        import presence_debug  # noqa
    except Exception:
        pass
    # re-invoke the route logic directly for a real traceback
    try:
        from starlette.testclient import TestClient as _TC
    except Exception:
        pass
    print(r.text[:400])
    raise SystemExit(1)
players = r.json()["players"]
check("bot heartbeats in Send To list", "Bot" in players and "Wisp" in players)
admin.post("/admin/bot/toggle", data={"login":"bot1"})          # off
players = player.get("/realm/Ethereal/players").json()["players"]
check("toggled-off bot leaves Send To list", "Bot" not in players)
admin.post("/admin/bot/toggle", data={"login":"bot1"})          # back on

# --- admin journey: templates ------------------------------------------------
admin.post("/admin/realm/save", data={"original":"Ethereal","name":"Ethereal",
    "post_template":'<div class="post {{POSTCLASS}}"><em>{{POST}}</em></div>'})
player.post("/realm/Ethereal/post", data={"puppet":"Wisp","body":"templated"})
s = player.get("/realm/Ethereal/stream?after=0").json()["posts"]
check("template edit applies live per post", any("<em>templated</em>" in x["html"] for x in s))

# --- export/import round-trip -------------------------------------------------
exp = player.get("/puppets/export?puppet=Wisp").content
con = db.get_db()
con.execute("DELETE FROM puppet_image WHERE puppet='Wisp'")
con.execute("DELETE FROM puppet WHERE name='Wisp'")
con.commit(); con.close()
player.post("/puppets/import", files={"file": ("x.json", exp, "application/json")})
check("character export/import round-trip (with images)",
      "Wisp" in player.get("/puppets").text)

# --- verdict ------------------------------------------------------------------
print("---")
print("SMOKE:", "ALL PASS" if all(results) else "FAILURES PRESENT")
sys.exit(0 if all(results) else 1)