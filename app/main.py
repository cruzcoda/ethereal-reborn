"""Ethereal Reborn - FastAPI application (rooms, chat, puppets, gallery, admin)."""
import os
import re
import secrets
import time
from datetime import datetime
from pathlib import Path

from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

from fastapi import FastAPI, Request, Form, UploadFile, File, HTTPException, Depends
from fastapi.responses import (HTMLResponse, RedirectResponse, JSONResponse,
                               FileResponse, Response)
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

try:
    from . import db
except ImportError:
    import db

db.init_db()
db.enable_wal()

app = FastAPI(title="Ethereal Reborn")
SECRET_KEY = db.load_or_create_secret()
app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY)
token_serializer = URLSafeTimedSerializer(SECRET_KEY)
REMEMBER_MAX_AGE = 180 * 24 * 3600  # 6 months
app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")
app.mount("/media", StaticFiles(directory=db.UPLOAD_DIR), name="media")
app.mount("/archives", StaticFiles(directory=db.ARCHIVE_DIR), name="archives")

from fastapi.templating import Jinja2Templates  # noqa: E402
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

VIDEO_EXTS = (".webm", ".mp4")
IMAGE_EXTS = (".png", ".gif", ".webp", ".jpg", ".jpeg")


def _is_video(filename: str) -> bool:
    """True for WebM/MP4 files (used by templates and the media pipeline)."""
    return filename.lower().endswith(VIDEO_EXTS)

templates.env.filters["is_video"] = _is_video


# ---------------------------------------------------------------- helpers
def current_user(request: Request):
    login = request.session.get("login")
    if not login:
        return None
    con = db.get_db()
    row = con.execute("SELECT * FROM puppeteer WHERE login=?", (login,)).fetchone()
    con.close()
    return row


def require_user(request: Request):
    user = current_user(request)
    if not user:
        raise HTTPException(status_code=303, headers={"Location": "/login"})
    return user


def require_admin(user=Depends(require_user)):
    if user["privs"] != "admin":
        raise HTTPException(status_code=403, detail="Admins only")
    return user


def render(request: Request, template: str, **ctx):
    ctx.setdefault("user", current_user(request))
    return templates.TemplateResponse(request, template, ctx)


def sanitize(text: str, max_len: int = 4000) -> str:
    return text.strip()[:max_len]


def authenticate_realm(request: Request, realm_row) -> bool:
    """True if current session may enter this realm."""
    if not realm_row["password"]:
        return True
    entered = request.session.get("realm_access", [])
    return realm_row["name"] in entered


# ---------------------------------------------------------------- pages
@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    con = db.get_db()
    realms = con.execute("SELECT * FROM realm ORDER BY name").fetchall()
    # live chatter counts per realm (characters present within the TTL)
    counts = {r["realm"]: r["c"] for r in con.execute(
        "SELECT realm, COUNT(*) c FROM presence "
        "WHERE puppet != '' AND last_seen >= datetime('now', ?) GROUP BY realm",
        (f"-{PRESENCE_TTL_SEC} seconds",)).fetchall()}
    puppets = []
    if request.session.get("login"):
        puppets = con.execute("SELECT name, tagline, avatar FROM puppet WHERE owner=? ORDER BY name",
                              (request.session["login"],)).fetchall()
    con.close()
    # Reflect the effective choice (session pick, else default) in the dropdown.
    chosen = request.session.get("selected_puppet") or ""
    owned = {p["name"] for p in puppets}
    if chosen and chosen not in owned:
        chosen = ""
    user_row = None
    if request.session.get("login"):
        con = db.get_db()
        user_row = con.execute("SELECT default_puppet FROM puppeteer WHERE login=?",
                               (request.session["login"],)).fetchone()
        con.close()
    effective = chosen or (user_row["default_puppet"] if user_row else "") or ""
    if effective and effective not in owned:
        effective = ""
    counts = {r["name"]: counts.get(r["name"], 0) for r in realms}
    return render(request, "index.html", realms=realms, puppets=puppets,
                  effective=effective, counts=counts)


@app.post("/session/puppet")
def set_session_puppet(request: Request, name: str = Form("")):
    """Portal character choice: which puppet to enter rooms as this session.
    Empty clears the choice (the account default then applies)."""
    user = require_user(request)
    if name:
        con = db.get_db()
        owned = con.execute("SELECT 1 FROM puppet WHERE name=? AND owner=?",
                            (name, user["login"])).fetchone()
        con.close()
        if not owned:
            raise HTTPException(403, "Not your puppet")
    request.session["selected_puppet"] = name
    return JSONResponse({"ok": True})


@app.post("/account/default-puppet")
def set_default_puppet(request: Request, name: str = Form("")):
    user = require_user(request)
    con = db.get_db()
    if name:
        owned = con.execute("SELECT 1 FROM puppet WHERE name=? AND owner=?",
                            (name, user["login"])).fetchone()
        if not owned:
            con.close()
            raise HTTPException(403, "Not your puppet")
    con.execute("UPDATE puppeteer SET default_puppet=? WHERE login=?", (name, user["login"]))
    con.commit()
    con.close()
    return JSONResponse({"ok": True})


@app.get("/login", response_class=HTMLResponse)
def login_get(request: Request):
    return render(request, "login.html", error=None)


@app.post("/login")
def login_post(request: Request, login: str = Form(...), password: str = Form(...)):
    ip = request.client.host if request.client else "unknown"
    entry = _login_failures.get(ip)
    if entry and entry["until"] > time.time():
        mins = max(1, int((entry["until"] - time.time()) / 60) + 1)
        return render(request, "login.html",
                      error=f"Too many failed attempts. Try again in about {mins} minute(s).")
    con = db.get_db()
    row = con.execute("SELECT * FROM puppeteer WHERE login=?", (login.strip().lower(),)).fetchone()
    con.close()
    if not row or not db.verify_password(password, row["password_hash"]):
        e = _login_failures.setdefault(ip, {"count": 0, "until": 0})
        e["count"] += 1
        if e["count"] >= LOGIN_MAX_FAILURES:
            e["until"] = time.time() + LOGIN_LOCKOUT_SEC
            e["count"] = 0
            return render(request, "login.html",
                          error="Too many failed attempts. Try again in about 15 minutes.")
        return render(request, "login.html", error="Invalid login or password.")
    if row["privs"] == "pending":
        return render(request, "login.html",
                      error="This account is awaiting administrator approval.")
    _login_failures.pop(ip, None)              # success clears the failure count
    request.session["login"] = row["login"]
    # Adopt any unclaimed files in the user's storage right at login, so the
    # gallery picker and room image dropdowns are ready immediately.
    _adopt_orphan_uploads(row["login"])
    return _with_remember_token(RedirectResponse("/", status_code=303), row["login"])


@app.get("/register", response_class=HTMLResponse)
def register_get(request: Request):
    return render(request, "register.html", error=None, notice=None)


@app.post("/register")
def register_post(request: Request, login: str = Form(...), name: str = Form(...),
                  email: str = Form(""), password: str = Form(...)):
    login = login.strip().lower()
    if not re.fullmatch(r"[a-z0-9_]{3,20}", login):
        return render(request, "register.html",
                      error="Login must be 3-20 characters: letters, numbers, underscore.")
    approval_on = db.get_setting("registration_approval") == "1"
    privs = "pending" if approval_on else "user"
    con = db.get_db()
    try:
        con.execute(
            "INSERT INTO puppeteer (login, name, email, password_hash, privs) VALUES (?,?,?,?,?)",
            (login, sanitize(name, 60), sanitize(email, 120), db.hash_password(password), privs))
        con.commit()
    except Exception:
        con.close()
        return render(request, "register.html", error="That login is already taken.")
    con.close()
    if approval_on:
        # Pending accounts cannot log in until an administrator approves them.
        return render(request, "register.html",
                      notice="Account created — awaiting administrator approval "
                             "before you can log in.")
    request.session["login"] = login
    return _with_remember_token(RedirectResponse("/", status_code=303), login)


def _with_remember_token(response, login: str):
    """Attach a short-lived remember-me token cookie; base.html JS moves it
    into localStorage and deletes the cookie."""
    token = token_serializer.dumps({"login": login, "iat": int(time.time())})
    response.set_cookie("et_token", token, max_age=60, httponly=False, samesite="lax")
    return response


@app.post("/auth/restore")
def auth_restore(request: Request, payload: dict):
    token = str(payload.get("token", ""))
    try:
        data = token_serializer.loads(token, max_age=REMEMBER_MAX_AGE)
    except SignatureExpired:
        return JSONResponse({"ok": False, "expired": True})
    except BadSignature:
        # Stale token (e.g. signed by an older server key) or corrupted data:
        # answer gracefully so the client just clears it and shows the login page.
        return JSONResponse({"ok": False, "expired": True})
    login = data["login"]
    already = request.session.get("login") == login
    request.session["login"] = login
    return JSONResponse({"ok": True, "restored": not already})


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return HTMLResponse(
        "<script>localStorage.removeItem('et_token'); location.href='/';</script>")


# ---------------------------------------------------------------- chat
def _split_fontlist(raw: str):
    """Parse 'Name=value,Name2=value2' font lists into [(name, value)]."""
    out = []
    for part in (raw or "").split(","):
        if "=" in part:
            n, v = part.split("=", 1)
            out.append((n.strip(), v.strip()))
    return out


def _adopt_orphan_uploads(login: str):
    """Register any unclaimed files in the user's storage folder as gallery
    entries with empty captions, so nothing uploaded is ever invisible."""
    folder = db.UPLOAD_DIR / login
    if not folder.exists():
        return
    con = db.get_db()
    tracked = {r["filename"] for r in con.execute(
        "SELECT filename FROM gallery WHERE owner=?", (login,)).fetchall()}
    added = 0
    for p in sorted(folder.iterdir()):
        if p.is_file() and f"{login}/{p.name}" not in tracked:
            con.execute("INSERT INTO gallery (owner, filename, caption) VALUES (?,?,'')",
                        (login, f"{login}/{p.name}"))
            added += 1
    if added:
        con.commit()
    con.close()


PRESENCE_TTL_SEC = 180  # chatters visible for 3 minutes after last activity


def _touch_presence(login: str, realm: str, puppet: str = ""):
    """One presence row per account+character: switching characters adds a
    second entry (room feels fuller) rather than replacing the old one."""
    con = db.get_db()
    con.execute(
        "INSERT INTO presence (login, realm, puppet, last_seen) VALUES (?,?,?,datetime('now')) "
        "ON CONFLICT(login, puppet) DO UPDATE SET realm=excluded.realm, "
        "last_seen=excluded.last_seen", (login, realm, puppet))
    con.execute("DELETE FROM presence WHERE last_seen < datetime('now', ?)",
                (f"-{PRESENCE_TTL_SEC} seconds",))
    con.commit()
    con.close()


def _room_chatters(realm: str, owner: str = ""):
    """Chatters for the landing page: every entry carries its character;
    account names are only exposed for mods/admins/room owners."""
    con = db.get_db()
    con.execute("DELETE FROM presence WHERE last_seen < datetime('now', ?)",
                (f"-{PRESENCE_TTL_SEC} seconds",))
    rows = con.execute(
        "SELECT p.login, p.puppet, u.name, u.privs, p.last_seen FROM presence p "
        "JOIN puppeteer u ON u.login = p.login WHERE p.realm=? ORDER BY p.login",
        (realm,)).fetchall()
    con.close()
    out = []
    for r in rows:
        elevated = r["privs"] in ("mod", "admin") or (owner and r["login"] == owner)
        role = "owner" if (owner and r["login"] == owner) else r["privs"]
        out.append({"puppet": r["puppet"], "name": r["name"] if elevated else "",
                    "elevated": elevated, "role": role})
    return out


def _realm_or_404(request: Request, name: str):
    user = current_user(request)
    if not user:
        return None, None, RedirectResponse("/login", status_code=303)
    con = db.get_db()
    realm = con.execute("SELECT * FROM realm WHERE name=?", (name,)).fetchone()
    con.close()
    if not realm:
        raise HTTPException(404, "No such realm")
    return user, realm, None


@app.get("/realm/{name}", response_class=HTMLResponse)
def realm_page(request: Request, name: str):
    """Landing page: description, current chatters, enter/leave buttons —
    rendered through the realm's splash template (macro-driven)."""
    user, realm, resp = _realm_or_404(request, name)
    if resp:
        return resp
    if realm["password"] and not authenticate_realm(request, realm):
        return render(request, "realm_gate.html", realm=realm, error="")
    chosen = request.session.get("selected_puppet") or ""
    if not chosen:
        chosen = user["default_puppet"] or ""
    chosen = chosen if chosen in {p["name"] for p in _user_puppets(user["login"])} else ""
    chatters = _room_chatters(name, realm["owner"] or "")

    chatter_bits = []
    for c in chatters:
        if not c["puppet"]:
            # no character selected: elevated accounts still show their name
            if c["elevated"]:
                chatter_bits.append(f"{_esc(c['name'])} ({_esc(c['role'])})")
            continue
        bit = f"<span class='mono'>{_esc(c['puppet'])}</span>"
        if c["elevated"]:
            bit += f" — {_esc(c['name'])} ({_esc(c['role'])})"
        chatter_bits.append(bit)
    chatters_list = (" · ".join(chatter_bits)
                     if chatter_bits else
                     "<span class='muted'>The room is empty right now.</span>")
    chosen_note = (f"<span class='muted'>You will enter playing "
                   f"<b>{_esc(chosen)}</b> (change on the "
                   f"<a class='DARK' href='/'>main page</a> or via Characters "
                   f"in the room).</span><br><br>") if chosen else ""
    widgets = {
        "{{ROOM_NAME}}": _esc(realm["name"]) + (" 🔒" if realm["password"] else ""),
        "{{GENRE}}": _esc(realm["genre"]),
        "{{RATING}}": _esc(realm["rating"]),
        "{{ROOM_DESCRIPTION}}": _esc(realm["description"]).replace("\n", "<br>")
                                  + ("<br><br>" if realm["description"] else ""),
        "{{CHOSEN_PUPPET}}": chosen_note,
        "{{CHATTERS_LIST}}": chatters_list,
        "{{ENTER_BUTTON}}": (
            f'<form method="get" action="/realm/{_esc(name)}/board" style="display:inline">'
            f'<button>Enter room</button></form>'),
        "{{LEAVE_BUTTON}}": (
            '<form method="get" action="/" style="display:inline">'
            '<button>Leave — back to the realm list</button></form>'),
    }
    template = realm["splash_html"] or DEFAULT_TEMPLATES["splash"]
    splash_body = template
    for macro, html in widgets.items():
        splash_body = splash_body.replace(macro, html)
    return render(request, "landing.html", realm=realm, splash_body=splash_body)


def _user_puppets(login: str):
    con = db.get_db()
    rows = con.execute("SELECT name FROM puppet WHERE owner=?", (login,)).fetchall()
    con.close()
    return rows


@app.get("/realm/{name}/board", response_class=HTMLResponse)
def realm_board(request: Request, name: str):
    user, realm, resp = _realm_or_404(request, name)
    if resp:
        return resp
    if realm["password"] and not authenticate_realm(request, realm):
        return RedirectResponse(f"/realm/{name}", status_code=303)
    chosen = request.session.get("selected_puppet") or ""
    if not chosen:
        chosen = user["default_puppet"] or ""
    _touch_presence(user["login"], name, chosen)
    return templates.TemplateResponse(request, "frameset.html",
                                      {"realm": realm, "user": user})


@app.post("/realm/{name}/enter")
def realm_enter(request: Request, name: str, password: str = Form("")):
    con = db.get_db()
    realm = con.execute("SELECT * FROM realm WHERE name=?", (name,)).fetchone()
    con.close()
    if not realm:
        raise HTTPException(404)
    if realm["password"] and not secrets.compare_digest(password, realm["password"]):
        return render(request, "realm_gate.html", realm=realm, error="Wrong room password")
    request.session.setdefault("realm_access", []).append(name)
    return RedirectResponse(f"/realm/{name}", status_code=303)


@app.get("/realm/{name}/thread", response_class=HTMLResponse)
def realm_thread(request: Request, name: str):
    user, realm, resp = _realm_or_404(request, name)
    if resp:
        return resp
    if realm["password"] and not authenticate_realm(request, realm):
        return RedirectResponse(f"/realm/{name}", status_code=303)
    return templates.TemplateResponse(request, "thread.html",
                                      {"realm": realm, "user": user})


def _chat_body(realm, user_login: str, chosen: str) -> str:
    """Render the chat pane body through the realm's CURRENT chatbox template.
    Shared by the compose page and the live-update endpoint."""
    con = db.get_db()
    puppets = con.execute("SELECT * FROM puppet WHERE owner=? ORDER BY name",
                          (user_login,)).fetchall()
    groups = con.execute("SELECT name FROM puppet_groups WHERE owner=? ORDER BY rowid",
                         (user_login,)).fetchall()
    owned_names = {p["name"] for p in puppets}
    if chosen and chosen not in owned_names:
        chosen = ""
    if not chosen:
        chosen = con.execute("SELECT default_puppet d FROM puppeteer WHERE login=?",
                             (user_login,)).fetchone()["d"] or ""
    if chosen and chosen not in owned_names:
        chosen = ""
    image_opts = '<option value="">-- Empty --</option>'
    if chosen:
        imgs = con.execute(
            "SELECT pi.filename, pi.is_default, g.caption "
            "FROM puppet_image pi "
            "LEFT JOIN gallery g ON g.owner=pi.owner AND g.filename=pi.filename "
            "WHERE pi.owner=? AND pi.puppet=? ORDER BY pi.rowid",
            (user_login, chosen)).fetchall()
        if not imgs:
            # No curated list for this character yet: fall back to the
            # player's gallery so the dropdown is never mysteriously empty.
            imgs = con.execute(
                "SELECT filename, 0 AS is_default, caption FROM gallery "
                "WHERE owner=? ORDER BY id", (user_login,)).fetchall()
        if imgs:
            def _label(im):
                label = (im["caption"] or im["filename"]).strip()
                if len(label) > 40:
                    label = label[:39] + "…"
                return ("* " if im["is_default"] else "") + label
            image_opts = "".join(
                f'<option value="{_esc(im["filename"])}" '
                f'{"selected" if im["is_default"] else ""}>'
                f'{_esc(_label(im))}</option>'
                for im in imgs)
    con.close()
    default_puppet = chosen
    image_select = (
        '<select name="image" id="image" title="Character image for this post">'
        + image_opts + '</select>')
    def puppet_option(p, eff):
        sel = " selected" if p["name"] == eff else ""
        return f'<option value="{p["name"]}"{sel}>{p["name"]}</option>'

    def puppet_select_html():
        """Grouped selector, original-style: ungrouped characters on top,
        then each group with its puppets, blank separators between groups.
        With no puppets at all, shows a status entry instead."""
        group_names = [g["name"] for g in groups]
        ungrouped = [p for p in puppets
                     if not p["assoc"] or p["assoc"] not in group_names]
        html = '<select name="puppet" id="puppet">'
        if not puppets:
            html += ('<option value="__none__" selected>'
                     '\u2014 You have no puppets yet \u2014</option>')
        else:
            # effective selection: the chosen/default puppet when valid,
            # otherwise the first puppet in display order
            display = ungrouped + [p for g in groups
                                   for p in puppets if p["assoc"] == g["name"]]
            eff = default_puppet if any(p["name"] == default_puppet
                                        for p in puppets) else \
                  (display[0]["name"] if display else None)
            html += "".join(puppet_option(p, eff) for p in ungrouped)
            for g in groups:
                members = [p for p in puppets if p["assoc"] == g["name"]]
                if not members:
                    continue
                html += '<option value="" disabled>\u2500\u2500\u2500\u2500</option>'
                html += f'<optgroup label="{_esc(g["name"])}">'
                html += "".join(puppet_option(p, eff) for p in members)
                html += '</optgroup>'
        html += '</select>'
        return html

    # --- widget builders: each chatbox macro expands to one working control.
    # IDs (puppet/image/color/face/size/sendto/body/sendbtn/refreshbtn/
    # editchars/sitebtn/acctbtn) are what the compose JavaScript wires up.
    widgets = {
        "{{PUPPET_SELECT}}": puppet_select_html(),
        "{{IMAGE_SELECT}}": image_select,
        "{{COLOR_SELECT}}": (
            '<select name="color" id="color">'
            + "".join(f'<option value="{code}" data-style="color:{code}">{name}</option>'
                      for name, code in _split_fontlist(realm["font_colors"]))
            + '</select>'),
        "{{FACE_SELECT}}": (
            '<select name="face" id="face">'
            + "".join(f'<option value="{val}">{name}</option>'
                      for name, val in _split_fontlist(realm["font_faces"]))
            + '</select>'),
        "{{SIZE_SELECT}}": (
            '<select name="size" id="size">'
            + "".join(f'<option value="{val}">{name}</option>'
                      for name, val in _split_fontlist(realm["font_sizes"]))
            + '</select>'),
        "{{SENDTO_SELECT}}": (
            '<select name="sendto" id="sendto" '
            'title="Address this message to someone">'
            '<option value="">Send to: everyone</option></select>'),
        "{{MESSAGE_BOX}}": (
            '<textarea name="body" id="body" rows="3" maxlength="4000" '
            'placeholder="Say something\u2026 (/me emote, /exit to leave)"></textarea>'),
        "{{POST_BUTTON}}": (
            '<button type="submit" id="sendbtn">Post</button>'),
        "{{REFRESH_BUTTON}}": (
            '<button type="button" id="refreshbtn" '
            'title="Refresh the thread display">Refresh</button>'),
        "{{CHARACTERS_BUTTON}}": (
            '<button type="button" id="editchars" '
            'title="Open the character editor">Characters</button>'),
        "{{SITE_BUTTON}}": (
            '<button type="button" id="sitebtn" '
            'title="Open the realm list in a new tab">Site</button>'),
        "{{ACCOUNT_BUTTON}}": (
            '<button type="button" id="acctbtn" '
            'title="Open account options in a new tab">Account</button>'),
    }
    chat_form = (
        '<div class="chat-layout">'
        '<div class="side-col">'
        '{{CHARACTERS_BUTTON}}{{SITE_BUTTON}}{{ACCOUNT_BUTTON}}'
        '</div>'
        '<form id="say" class="say">'
        '<div class="say-row">'
        '<span class="grp" title="Character controls">'
        '{{PUPPET_SELECT}}{{IMAGE_SELECT}}'
        '</span>'
        '<span class="grp-div">|</span>'
        '<span class="grp" title="Font controls">'
        '{{COLOR_SELECT}}{{FACE_SELECT}}{{SIZE_SELECT}}'
        '</span>'
        '<span class="grp-div">|</span>'
        '<span class="grp" title="Targeting">'
        '{{SENDTO_SELECT}}'
        '</span>'
        '</div>'
        '<div class="say-row">'
        '{{MESSAGE_BOX}}'
        '<div class="say-buttons">'
        '{{POST_BUTTON}}{{REFRESH_BUTTON}}'
        '</div></div></form></div>'
    )
    puppet_list = "".join(puppet_option(p, default_puppet) for p in puppets)

    def expand_macros(text: str) -> str:
        # CHAT_FORM/PUPPET_LIST first: the full form itself contains widget
        # macros, which the widget pass then expands everywhere.
        text = text.replace("{{CHAT_FORM}}", chat_form) \
                    .replace("{{PUPPET_LIST}}", puppet_list)
        for macro, html in widgets.items():
            text = text.replace(macro, html)
        return text

    template = realm["chat_html"] or DEFAULT_TEMPLATES["chatbox"]
    return expand_macros(template)


@app.get("/realm/{name}/compose", response_class=HTMLResponse)
def realm_compose(request: Request, name: str):
    user, realm, resp = _realm_or_404(request, name)
    if resp:
        return resp
    if realm["password"] and not authenticate_realm(request, realm):
        return RedirectResponse(f"/realm/{name}", status_code=303)
    chosen = request.session.get("selected_puppet") or ""
    body = _chat_body(realm, user["login"], chosen)
    return templates.TemplateResponse(request, "compose.html",
                                      {"realm": realm, "user": user,
                                       "chat_body": body, "chat_css": realm["chat_css"]})


@app.get("/realm/{name}/chatbox")
def realm_chatbox(request: Request, name: str):
    """Freshly rendered chat pane body + template version, for live updates."""
    user, realm, resp = _realm_or_404(request, name)
    if resp:
        return resp
    if realm["password"] and not authenticate_realm(request, realm):
        raise HTTPException(403)
    chosen = request.session.get("selected_puppet") or ""
    body = _chat_body(realm, user["login"], chosen)
    return JSONResponse({"body": body, "v": realm["tpl_version"] or 0})


@app.get("/realm/{name}/players")
def realm_players(request: Request, name: str):
    """Characters currently in the room (for the 'Send To' selector)."""
    user = require_user(request)
    con = db.get_db()
    rows = con.execute(
        "SELECT DISTINCT puppet FROM presence WHERE realm=? AND puppet != '' "
        "AND last_seen >= datetime('now', ?) ORDER BY puppet",
        (name, f"-{PRESENCE_TTL_SEC} seconds")).fetchall()
    con.close()
    return JSONResponse({"players": [r["puppet"] for r in rows]})


@app.get("/realm/{name}/stream")
def realm_stream(request: Request, name: str, after: int = 0,
                 tail: int = 0, within_minutes: int = 0):
    user = require_user(request)
    con = db.get_db()
    realm = con.execute("SELECT * FROM realm WHERE name=?", (name,)).fetchone()
    if not realm or not authenticate_realm(request, realm):
        con.close()
        raise HTTPException(403)
    _touch_presence(user["login"], name,
                    request.session.get("selected_puppet") or "")
    # Optional reconnect context: `tail` recent posts (id <= after) plus a
    # time floor (`within_minutes`) so reconnects only pull recent history.
    extra, args = "", []
    if within_minutes and int(within_minutes) > 0:
        extra = " AND post.timestamp >= datetime('now', ?)"
        args.append(f"-{int(within_minutes)} minutes")
    new_rows = con.execute(
        f"SELECT post.id, post.puppet, post.puppeteer, post.class, post.body, post.timestamp, "
        f"post.color, post.face, post.size, post.image, "
        f"puppet.avatar AS avatar, puppet.tagline AS tagline, "
        f"puppet.description AS description, "
        f"pi.filename AS default_image "
        f"FROM post LEFT JOIN puppet ON puppet.name=post.puppet AND puppet.owner=post.puppeteer "
        f"LEFT JOIN puppet_image pi ON pi.owner=post.puppeteer AND pi.puppet=post.puppet "
        f"AND pi.is_default=1 "
        f"WHERE post.realm=? AND post.id>? {extra} ORDER BY post.id DESC LIMIT 50",
        [name, after] + args).fetchall()
    tail_rows = []
    if tail and int(tail) > 0:
        tail_rows = con.execute(
            f"SELECT post.id, post.puppet, post.puppeteer, post.class, post.body, post.timestamp, "
            f"post.color, post.face, post.size, post.image, "
            f"puppet.avatar AS avatar, puppet.tagline AS tagline, "
            f"puppet.description AS description, "
            f"pi.filename AS default_image "
            f"FROM post LEFT JOIN puppet ON puppet.name=post.puppet AND puppet.owner=post.puppeteer "
            f"LEFT JOIN puppet_image pi ON pi.owner=post.puppeteer AND pi.puppet=post.puppet "
            f"AND pi.is_default=1 "
            f"WHERE post.realm=? AND post.id<=? {extra} ORDER BY post.id DESC LIMIT ?",
            [name, after] + args + [int(tail)]).fetchall()
    merged = {}
    for r in list(new_rows) + list(tail_rows):
        merged[r["id"]] = r
    rows = [merged[i] for i in sorted(merged)]
    # Server-side formatting: every post is rendered through the realm's
    # CURRENT saved template (default or custom) at read time, so template
    # edits apply to new posts immediately — no reload, no stale copies.
    videos_ok = (db.get_setting("videos_enabled_site", "1") == "1"
                 and int(realm["videos_enabled"] or 0) != 0)
    divider = realm["splitter_html"] or ""
    posts = []
    for r in rows:                             # rows are ascending: oldest first
        p = dict(r)
        p["_odd"] = (p["id"] % 2 == 0)          # stable alternating highlight
        html = _render_post_static(p, realm, videos_ok)
        posts.append({"id": p["id"], "html": (divider + html) if divider else html})
    con.close()
    return JSONResponse({"posts": posts, "last": posts[-1]["id"] if posts else after})


@app.post("/realm/{name}/post")
async def realm_post(request: Request, name: str, puppet: str = Form(...), body: str = Form(""),
                     color: str = Form(""), face: str = Form(""), size: str = Form(""),
                     image: str = Form("")):
    user = require_user(request)
    # Literary formatting: normalize line endings but PRESERVE leading tabs
    # and spaces — indentation is part of the writing.
    body = body.replace("\r\n", "\n").replace("\r", "\n")[:4000]
    if not body.strip():
        return JSONResponse({"ok": False})          # whitespace-only = no post
    cls, text = "general", body
    if body.startswith("/me "):                     # emote
        cls, text = "emote", body[4:]
    elif body.startswith("/osd "):                  # out-of-character style
        cls, text = "general", f"[OOC] {body[5:]}"
    elif body.lower() == "/exit":
        return RedirectResponse("/", status_code=303)
    con = db.get_db()
    realm = con.execute("SELECT * FROM realm WHERE name=?", (name,)).fetchone()
    if not realm or not authenticate_realm(request, realm):
        con.close()
        raise HTTPException(403)
    puppet = puppet if puppet != "__none__" else None
    if puppet:
        owned = con.execute("SELECT 1 FROM puppet WHERE name=? AND owner=?",
                            (puppet, user["login"])).fetchone()
        if not owned:
            con.close()
            raise HTTPException(403, "Not your puppet")
    if cls == "emote":
        text = f"{puppet or user['name']} {text}"
    con.execute(
        "INSERT INTO post (realm, puppet, puppeteer, class, body, color, face, size, image) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (name, puppet, user["login"], cls, text,
         sanitize(color, 60), sanitize(face, 80), sanitize(size, 20),
         sanitize(image, 200)))
    con.commit()
    con.close()
    _touch_presence(user["login"], name, puppet or "")
    return JSONResponse({"ok": True})


@app.get("/api/puppet-groups")
def api_puppet_groups(request: Request):
    """The user's puppet groups, FIFO order."""
    user = require_user(request)
    con = db.get_db()
    rows = con.execute("SELECT name FROM puppet_groups WHERE owner=? ORDER BY rowid",
                       (user["login"],)).fetchall()
    con.close()
    return JSONResponse({"groups": [r["name"] for r in rows]})


@app.post("/puppets/groups/add")
def puppet_groups_add(request: Request, name: str = Form(...)):
    user = require_user(request)
    name = sanitize(name.strip(), 25)
    if not re.fullmatch(r"[\w\- ]{3,25}", name):
        raise HTTPException(400, "Group name must be 3-25 characters (letters, numbers, underscore)")
    con = db.get_db()
    try:
        con.execute("INSERT INTO puppet_groups (owner, name) VALUES (?,?)",
                    (user["login"], name))
        con.commit()
    except Exception:
        con.close()
        raise HTTPException(400, "That group already exists")
    con.close()
    return RedirectResponse("/puppets", status_code=303)


@app.post("/puppets/groups/rename")
def puppet_groups_rename(request: Request, original: str = Form(...), name: str = Form(...)):
    user = require_user(request)
    original = sanitize(original.strip(), 25)
    name = sanitize(name.strip(), 25)
    if not re.fullmatch(r"[\w\- ]{3,25}", name):
        raise HTTPException(400, "Group name must be 3-25 characters")
    con = db.get_db()
    try:
        con.execute("UPDATE puppet_groups SET name=? WHERE owner=? AND name=?",
                    (name, user["login"], original))
        # carry the group's characters across the rename
        con.execute("UPDATE puppet SET assoc=? WHERE owner=? AND assoc=?",
                    (name, user["login"], original))
        con.commit()
    except Exception:
        con.close()
        raise HTTPException(400, "That group already exists")
    con.close()
    return RedirectResponse("/puppets", status_code=303)


@app.post("/puppets/groups/delete")
def puppet_groups_delete(request: Request, name: str = Form(...)):
    user = require_user(request)
    name = sanitize(name.strip(), 25)
    con = db.get_db()
    con.execute("DELETE FROM puppet_groups WHERE owner=? AND name=?", (user["login"], name))
    # characters in the group become ungrouped, not deleted
    con.execute("UPDATE puppet SET assoc='' WHERE owner=? AND assoc=?",
                (user["login"], name))
    con.commit()
    con.close()
    return RedirectResponse("/puppets", status_code=303)


@app.get("/api/puppet-images")
def api_puppet_images(request: Request, puppet: str = ""):
    """FIFO-ordered image list for a puppet; default flagged. Empty list if none."""
    user = require_user(request)
    _adopt_orphan_uploads(user["login"])
    con = db.get_db()
    rows = con.execute(
        "SELECT pi.filename, pi.is_default, g.caption "
        "FROM puppet_image pi "
        "LEFT JOIN gallery g ON g.owner=pi.owner AND g.filename=pi.filename "
        "WHERE pi.owner=? AND pi.puppet=? ORDER BY pi.rowid",
        (user["login"], puppet)).fetchall()
    con.close()
    return JSONResponse({"images": [dict(r) for r in rows]})


@app.get("/api/gallery")
def api_gallery(request: Request):
    """The user's gallery entries, for the character-editor image picker."""
    user = require_user(request)
    _adopt_orphan_uploads(user["login"])
    con = db.get_db()
    rows = con.execute("SELECT filename, caption FROM gallery WHERE owner=? ORDER BY id DESC",
                       (user["login"],)).fetchall()
    con.close()
    return JSONResponse({"images": [dict(r) for r in rows]})


@app.post("/puppets/images/add")
def puppet_image_add(request: Request, puppet: str = Form(...), filename: str = Form(...)):
    user = require_user(request)
    filename = sanitize(filename, 200).strip()
    if not filename:
        raise HTTPException(400, "Empty image path")
    con = db.get_db()
    owned = con.execute("SELECT 1 FROM puppet WHERE name=? AND owner=?",
                        (puppet, user["login"])).fetchone()
    if not owned:
        con.close()
        raise HTTPException(403, "Not your puppet")
    con.execute("INSERT OR IGNORE INTO puppet_image (owner, puppet, filename, is_default) "
                "VALUES (?,?,?,0)", (user["login"], puppet, filename))
    con.commit()
    con.close()
    return RedirectResponse("/puppets", status_code=303)


@app.post("/puppets/images/remove")
def puppet_image_remove(request: Request, puppet: str = Form(...), filename: str = Form(...)):
    user = require_user(request)
    con = db.get_db()
    con.execute("DELETE FROM puppet_image WHERE owner=? AND puppet=? AND filename=?",
                (user["login"], puppet, filename))
    # if the removed one was the default, promote the oldest remaining image
    was_default = con.execute(
        "SELECT avatar FROM puppet WHERE name=? AND owner=? AND avatar=?",
        (puppet, user["login"], filename)).fetchone()
    if was_default:
        nxt = con.execute(
            "SELECT filename FROM puppet_image WHERE owner=? AND puppet=? ORDER BY rowid LIMIT 1",
            (user["login"], puppet)).fetchone()
        new_default = nxt["filename"] if nxt else ""
        con.execute("UPDATE puppet SET avatar=? WHERE name=? AND owner=?",
                    (new_default, puppet, user["login"]))
        con.execute("UPDATE puppet_image SET is_default=0 WHERE owner=? AND puppet=?",
                    (user["login"], puppet))
        if new_default:
            con.execute("UPDATE puppet_image SET is_default=1 WHERE owner=? AND puppet=? AND filename=?",
                        (user["login"], puppet, new_default))
    con.commit()
    con.close()
    return RedirectResponse("/puppets", status_code=303)


@app.post("/puppets/images/default")
def puppet_image_default(request: Request, puppet: str = Form(...), filename: str = Form(...)):
    user = require_user(request)
    con = db.get_db()
    con.execute("UPDATE puppet_image SET is_default=0 WHERE owner=? AND puppet=?",
                (user["login"], puppet))
    con.execute("UPDATE puppet_image SET is_default=1 WHERE owner=? AND puppet=? AND filename=?",
                (user["login"], puppet, filename))
    con.execute("UPDATE puppet SET avatar=? WHERE name=? AND owner=?",
                (filename, puppet, user["login"]))
    con.commit()
    con.close()
    return RedirectResponse("/puppets", status_code=303)


@app.get("/api/puppets")
def api_puppets(request: Request):
    user = require_user(request)
    con = db.get_db()
    rows = con.execute(
        "SELECT name, tagline, avatar, assoc FROM puppet WHERE owner=? ORDER BY name",
        (user["login"],)).fetchall()
    con.close()
    return JSONResponse({"puppets": [dict(r) for r in rows]})


# ---------------------------------------------------------------- puppets (characters)
@app.get("/puppets", response_class=HTMLResponse)
def puppet_list(request: Request, imported: int = 0):
    user = require_user(request)
    con = db.get_db()
    puppets = con.execute("SELECT * FROM puppet WHERE owner=? ORDER BY name",
                          (user["login"],)).fetchall()
    con.close()
    return render(request, "puppets.html", puppets=puppets, imported=imported)


@app.post("/puppets/save")
async def puppet_save(request: Request, original: str = Form(""), name: str = Form(...),
                      tagline: str = Form(""), description: str = Form(""),
                      avatar: str = Form(""), is_default: str = Form(""),
                      assoc: str = Form("")):
    user = require_user(request)
    con = db.get_db()
    assoc = sanitize(assoc.strip(), 25)
    if assoc:   # the target group must belong to this user
        owned_group = con.execute("SELECT 1 FROM puppet_groups WHERE owner=? AND name=?",
                                  (user["login"], assoc)).fetchone()
        if not owned_group:
            assoc = ""
    if original and original != name:
        # migrate the image list to the new name
        con.execute("UPDATE puppet_image SET puppet=? WHERE owner=? AND puppet=?",
                    (name, user["login"], original))
        con.execute("DELETE FROM puppet WHERE name=? AND owner=?", (original, user["login"]))
    con.execute(
        "INSERT OR REPLACE INTO puppet (name, owner, tagline, description, avatar, assoc) "
        "VALUES (?,?,?,?,?,?)",
        (sanitize(name, 40), user["login"], sanitize(tagline, 120),
         sanitize(description, 8000), avatar, assoc))
    # keep the image list in sync: the avatar field is the default image
    if avatar:
        con.execute("INSERT OR IGNORE INTO puppet_image (owner, puppet, filename, is_default) "
                    "VALUES (?,?,?,0)", (user["login"], name, avatar))
        con.execute("UPDATE puppet_image SET is_default=0 WHERE owner=? AND puppet=?",
                    (user["login"], name))
        con.execute("UPDATE puppet_image SET is_default=1 WHERE owner=? AND puppet=? AND filename=?",
                    (user["login"], name, avatar))
    # Default flag: this puppet takes over as the account's default character.
    if is_default:
        con.execute("UPDATE puppeteer SET default_puppet=? WHERE login=?",
                    (sanitize(name, 40), user["login"]))
    con.commit()
    con.close()
    # Land back in the editor for the saved character (preview refreshes there).
    return RedirectResponse(f"/puppets?edit={sanitize(name, 40)}", status_code=303)


@app.get("/puppets/export")
def puppets_export(request: Request, puppet: str = ""):
    user = require_user(request)
    con = db.get_db()
    if puppet:
        rows = con.execute("SELECT name, tagline, avatar, description FROM puppet "
                           "WHERE owner=? AND name=? ORDER BY name",
                           (user["login"], sanitize(puppet, 40))).fetchall()
    else:
        rows = con.execute("SELECT name, tagline, avatar, description FROM puppet WHERE owner=? ORDER BY name",
                           (user["login"],)).fetchall()
    images = con.execute(
        "SELECT puppet, filename, is_default FROM puppet_image WHERE owner=? ORDER BY rowid",
        (user["login"],)).fetchall()
    con.close()
    by_puppet = {}
    for im in images:
        by_puppet.setdefault(im["puppet"], []).append(
            {"filename": im["filename"], "default": bool(im["is_default"])})
    puppets = []
    for r in rows:
        d = dict(r)
        d["images"] = by_puppet.get(r["name"], [])
        puppets.append(d)
    single = bool(puppet) and len(puppets) == 1
    payload = _json.dumps({
        "format": "ethereal-puppets", "version": 2,
        "owner": user["login"],
        **({"puppet": puppets[0]} if single else {"puppets": puppets}),
    }, indent=2, ensure_ascii=False)
    stamp = datetime.now().strftime("%Y%m%d")
    fname = (f"{user['login']}-{sanitize(puppet, 40)}-{stamp}.json" if single
             else f"{user['login']}-puppets-{stamp}.json")
    return Response(
        content=payload,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.post("/puppets/import")
async def puppets_import(request: Request, file: UploadFile = File(...)):
    user = require_user(request)
    raw = (await file.read()).decode("utf-8", errors="replace")
    try:
        data = _json.loads(raw)
    except Exception:
        raise HTTPException(400, "That file is not valid JSON")
    if isinstance(data, dict) and "puppets" in data:
        puppets = data["puppets"]          # full-roster export
    elif isinstance(data, dict) and "puppet" in data:
        puppets = [data["puppet"]]         # single-character export
    elif isinstance(data, list):
        puppets = data
    else:
        raise HTTPException(400, "No puppet data found in that file")
    if not isinstance(puppets, list):
        raise HTTPException(400, "No puppet data found in that file")
    con = db.get_db()
    added = 0
    for p in puppets[:500]:
        if not isinstance(p, dict) or not p.get("name"):
            continue
        name = sanitize(str(p["name"]), 40)
        if not name:
            continue
        con.execute(
            "INSERT OR REPLACE INTO puppet (name, owner, tagline, avatar, description) "
            "VALUES (?,?,?,?,?)",
            (name, user["login"], sanitize(str(p.get("tagline") or ""), 120),
             sanitize(str(p.get("avatar") or ""), 200),
             sanitize(str(p.get("description") or ""), 8000)))
        # restore the image list (v2 exports); references may need re-uploading
        con.execute("DELETE FROM puppet_image WHERE owner=? AND puppet=?",
                    (user["login"], name))
        for im in (p.get("images") or [])[:100]:
            if not isinstance(im, dict) or not im.get("filename"):
                continue
            con.execute(
                "INSERT OR IGNORE INTO puppet_image (owner, puppet, filename, is_default) "
                "VALUES (?,?,?,?)",
                (user["login"], name, sanitize(str(im["filename"]), 200),
                 1 if im.get("default") else 0))
        added += 1
    con.commit()
    con.close()
    return RedirectResponse(f"/puppets?imported={added}", status_code=303)


@app.post("/puppets/delete")
def puppet_delete(request: Request, name: str = Form(...)):
    user = require_user(request)
    con = db.get_db()
    con.execute("DELETE FROM puppet WHERE name=? AND owner=?", (name, user["login"]))
    con.execute("DELETE FROM puppet_image WHERE owner=? AND puppet=?", (name, user["login"]))
    con.commit()
    con.close()
    return RedirectResponse("/puppets", status_code=303)


# ---------------------------------------------------------------- account
@app.get("/account", response_class=HTMLResponse)
def account_page(request: Request):
    user = require_user(request)
    con = db.get_db()
    gallery = con.execute("SELECT * FROM gallery WHERE owner=? ORDER BY id DESC",
                          (user["login"],)).fetchall()
    con.close()
    _adopt_orphan_uploads(user["login"])
    con = db.get_db()
    gallery = con.execute("SELECT * FROM gallery WHERE owner=? ORDER BY id DESC",
                          (user["login"],)).fetchall()
    con.close()
    return render(request, "account.html", user=user, gallery=gallery, extra_files=[],
                  storage_path=f"/media/{user['login']}/")


@app.post("/account/save")
def account_save(request: Request, name: str = Form(...), email: str = Form(""),
                 old_password: str = Form(""), new_password: str = Form("")):
    user = require_user(request)
    con = db.get_db()
    if new_password:
        if not db.verify_password(old_password, user["password_hash"]):
            con.close()
            return render(request, "account.html", user=user, gallery=[], extra_files=[],
                          storage_path=f"/media/{user['login']}/",
                          error="Current password is incorrect — password not changed.")
        con.execute("UPDATE puppeteer SET name=?, email=?, password_hash=? WHERE login=?",
                    (sanitize(name, 60), sanitize(email, 120),
                     db.hash_password(new_password), user["login"]))
    else:
        con.execute("UPDATE puppeteer SET name=?, email=? WHERE login=?",
                    (sanitize(name, 60), sanitize(email, 120), user["login"]))
    con.commit()
    con.close()
    return RedirectResponse("/account", status_code=303)


# ---------------------------------------------------------------- gallery
@app.get("/gallery", response_class=HTMLResponse)
def gallery(request: Request):
    user = require_user(request)
    _adopt_orphan_uploads(user["login"])
    con = db.get_db()
    images = con.execute("SELECT * FROM gallery WHERE owner=? ORDER BY id DESC",
                         (user["login"],)).fetchall()
    con.close()
    return render(request, "gallery.html", images=images,
                  videos_site=db.get_setting("videos_enabled_site", "1") == "1")


MAX_UPLOAD_BYTES = 10 * 1024 * 1024      # 10 MB per image
MAX_VIDEO_BYTES = 50 * 1024 * 1024      # 50 MB per video


@app.post("/gallery/upload")
async def gallery_upload(request: Request, caption: str = Form(""), file: UploadFile = File(...)):
    user = require_user(request)
    orig = Path(file.filename).name
    ext = Path(orig).suffix.lower()
    if ext in VIDEO_EXTS:
        # Site-level toggle: the admin can disable video uploads completely.
        if db.get_setting("videos_enabled_site", "1") != "1":
            raise HTTPException(400, "Video uploads are disabled on this site")
    elif ext not in IMAGE_EXTS:
        raise HTTPException(400, "Only gif, png, webp, jpg, mp4, or webp files allowed")
    folder = db.UPLOAD_DIR / user["login"]
    folder.mkdir(exist_ok=True)
    # Keep the source file name (sanitized); on collision, append -1, -2, ...
    base = re.sub(r"[^A-Za-z0-9_.\- ]", "_", Path(orig).stem).strip()[:60] or "media"
    fname = f"{base}{ext}"
    n = 1
    while (folder / fname).exists():
        fname = f"{base}-{n}{ext}"
        n += 1
    content = await file.read()
    cap = MAX_VIDEO_BYTES if ext in VIDEO_EXTS else MAX_UPLOAD_BYTES
    if len(content) > cap:
        raise HTTPException(400, f"File is too large ({cap // (1024 * 1024)} MB maximum)")
    (folder / fname).write_bytes(content)
    con = db.get_db()
    con.execute("INSERT INTO gallery (owner, filename, caption) VALUES (?,?,?)",
                (user["login"], f"{user['login']}/{fname}", sanitize(caption, 120)))
    con.commit()
    con.close()
    return RedirectResponse("/gallery", status_code=303)


@app.post("/gallery/rename")
def gallery_rename(request: Request, id: int = Form(...), newname: str = Form(...)):
    user = require_user(request)
    con = db.get_db()
    row = con.execute("SELECT * FROM gallery WHERE id=? AND owner=?", (id, user["login"])).fetchone()
    if not row:
        con.close()
        raise HTTPException(404)
    newname = Path(newname.strip()).name
    ext = Path(newname).suffix.lower()
    if ext != Path(row["filename"]).suffix.lower():
        con.close()
        raise HTTPException(400, "The file extension must stay the same")
    base = re.sub(r"[^A-Za-z0-9_.\- ]", "_", Path(newname).stem).strip()[:60]
    if not base:
        con.close()
        raise HTTPException(400, "Invalid name")
    new_rel = f"{user['login']}/{base}{ext}"
    old_path = db.UPLOAD_DIR / row["filename"]
    new_path = db.UPLOAD_DIR / new_rel
    if new_path.exists() and new_path != old_path:
        con.close()
        raise HTTPException(400, "A file with that name already exists")
    if old_path.exists():
        old_path.rename(new_path)
    # Oldschool behavior: only the file and the gallery entry are updated.
    # References in puppet avatars, room headers, descriptions, and CSS are
    # the owner's responsibility — expect broken images and fix them by hand.
    con.execute("UPDATE gallery SET filename=? WHERE id=?", (new_rel, id))
    con.commit()
    con.close()
    return RedirectResponse("/gallery", status_code=303)


@app.post("/gallery/delete")
def gallery_delete(request: Request, id: int = Form(...)):
    user = require_user(request)
    con = db.get_db()
    row = con.execute("SELECT * FROM gallery WHERE id=? AND owner=?", (id, user["login"])).fetchone()
    if row:
        path = db.UPLOAD_DIR / row["filename"]
        if path.exists():
            path.unlink()
        con.execute("DELETE FROM gallery WHERE id=?", (id,))
        con.commit()
    con.close()
    return RedirectResponse("/gallery", status_code=303)


# ---------------------------------------------------------------- bot worker (LLM NPCs)
import json as _json
import threading
import urllib.request

LMSTUDIO_URL = "http://127.0.0.1:1234/v1"   # LM Studio local server

# Site default templates — shown in the Realm editor so owners can copy,
# edit elsewhere, and paste back. Clearing a field restores these defaults.
DEFAULT_TEMPLATES = {
    "post": (
        '<div class="post {{POSTCLASS}}">\n'
        '  {{IMAGE}}\n'
        '  <div class="post-content">\n'
        '    <div class="post-header"><span class="who">{{NAME}}</span></div>\n'
        '    <div class="post-sub">{{TAGLINE}}<span class="stamp">{{DATETIME}}</span></div>\n'
        '    {{DESCRIPTION}}\n'
        '    <div class="post-body"><span style="{{STYLE}}">{{POST}}</span></div>\n'
        '  </div>\n'
        '</div>'
    ),
    "chatbox": (
        '<div class="chat-layout">\n'
        '  <div class="side-col">\n'
        '    {{CHARACTERS_BUTTON}}\n'
        '    {{SITE_BUTTON}}\n'
        '    {{ACCOUNT_BUTTON}}\n'
        '  </div>\n'
        '  <form id="say" class="say">\n'
        '    <div class="say-row">\n'
        '      <span class="grp" title="Character controls">'
        '{{PUPPET_SELECT}}{{IMAGE_SELECT}}</span>\n'
        '      <span class="grp-div">|</span>\n'
        '      <span class="grp" title="Font controls">'
        '{{COLOR_SELECT}}{{FACE_SELECT}}{{SIZE_SELECT}}</span>\n'
        '      <span class="grp-div">|</span>\n'
        '      <span class="grp" title="Targeting">{{SENDTO_SELECT}}</span>\n'
        '    </div>\n'
        '    <div class="say-row">\n'
        '      {{MESSAGE_BOX}}\n'
        '      <div class="say-buttons">{{POST_BUTTON}}{{REFRESH_BUTTON}}</div>\n'
        '    </div>\n'
        '  </form>\n'
        '</div>'
    ),
    "divider": "",
    "splash": (
        '<div class="fancy_holder">\n'
        ' <table class="fancy" cellspacing="0">\n'
        '  <tr><td class="fancy_title">{{ROOM_NAME}}</td></tr>\n'
        '  <tr><td class="fancy_follow">{{GENRE}} · rated {{RATING}}</td></tr>\n'
        '  <tr><td class="fancy_div"></td></tr>\n'
        '  <tr><td class="fancy_blank">\n'
        '    {{ROOM_DESCRIPTION}}\n'
        '    {{CHOSEN_PUPPET}}\n'
        '  </td></tr>\n'
        '  <tr><td class="fancy_div"></td></tr>\n'
        '  <tr><td class="fancy_sub">Current chatters</td></tr>\n'
        '  <tr><td class="fancy_blank">{{CHATTERS_LIST}}</td></tr>\n'
        '  <tr><td class="fancy_div"></td></tr>\n'
        '  <tr><td class="fancy_blank" align="center">'
        '{{ENTER_BUTTON}} {{LEAVE_BUTTON}}</td></tr>\n'
        ' </table>\n'
        ' <div class="fancy_help">\n'
        '  <b>Quick Help</b><br><br>\n'
        '  This is the entrance to the realm. Current chatters are those active\n'
        '  within the last few minutes. Entering places you in the room\'s chat;\n'
        '  use /exit or the leave link to return here.\n'
        ' </div>\n'
        '</div>'
    ),
}


def _extract_pane_css(template_file: str) -> str:
    """Pull the <style> block out of a pane template so the Realm editor can
    show owners the exact default CSS that pane runs (single source of truth)."""
    try:
        text = (Path(__file__).parent / "templates" / template_file).read_text(encoding="utf-8")
        blocks = re.findall(r"<style>(.*?)</style>", text, flags=re.S)
        # the panes carry a small realm-override <style> first; the real
        # default CSS is the longest block
        best = max(blocks, key=len, default="")
        return best.strip() if best and "{{" not in best[:20] else ""
    except Exception:
        return ""


DEFAULT_TEMPLATES["css"] = _extract_pane_css("thread.html")
DEFAULT_TEMPLATES["chat_css"] = _extract_pane_css("compose.html")

BOT_TICK_SEC = 3
BOT_CONTEXT_POSTS = 15


def _lm_chat(messages, model="", max_tokens=600, temperature=0.9, base_url=""):
    base = (base_url or LMSTUDIO_URL).rstrip("/")
    payload = _json.dumps({
        "model": model or "local-model",
        "messages": messages,
        "max_tokens": max(16, min(int(max_tokens or 600), 4096)),
        "temperature": max(0.0, min(float(temperature if temperature is not None else 0.9), 2.0)),
    }).encode()
    req = urllib.request.Request(
        f"{base}/chat/completions", data=payload,
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = _json.loads(resp.read())
    return (data["choices"][0]["message"]["content"] or "").strip()


def _clean_reply(text: str) -> str:
    """Strip reasoning blocks and filler that small models emit."""
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S | re.I)
    text = re.sub(r"<\|?thinking\|?>.*?<\|?/thinking\|?>", "", text, flags=re.S | re.I)
    text = text.strip()
    # leading labels like "Reply:" or "Oracle:"
    text = re.sub(r"^(reply|message|post)\s*:\s*", "", text, flags=re.I)
    return text.strip()


_bot_queues = {}          # login -> FIFO list of pending directed messages
BOT_QUEUE_MAX = 10

# Login rate limiting: per-address failed-attempt tracking. After too many
# failures, that address is locked out of logging in for a cooldown period.
_login_failures = {}                       # ip -> {"count": n, "until": epoch}
LOGIN_MAX_FAILURES = 5
LOGIN_LOCKOUT_SEC = 15 * 60                # 15 minutes


def _bot_transcript(rows, puppet):
    lines = []
    for p in rows:
        who = p["puppet"] or (p["puppeteer"] or "system")
        body = p["body"]
        if p["puppeteer"] and p["puppeteer"] == p.get("_bot_login"):
            who = f"{who} (you)"
        lines.append(f"{who}: {body}")
    return "\n".join(lines)


def _bot_tick():
    con = db.get_db()
    bots = con.execute("SELECT * FROM bot WHERE enabled=1").fetchall()
    # LM Studio endpoint: site-level setting (Admin → Site Settings),
    # falling back to the built-in default.
    base_url = db.get_setting("lmstudio_url", LMSTUDIO_URL) or LMSTUDIO_URL
    # Heartbeat: active bots stay present in their room (Send To list,
    # landing-page chatters) for as long as they are toggled on.
    for bot in bots:
        con.execute(
            "INSERT INTO presence (login, realm, puppet, last_seen) "
            "VALUES (?,?,?,datetime('now')) "
            "ON CONFLICT(login, puppet) DO UPDATE SET realm=excluded.realm, "
            "last_seen=excluded.last_seen",
            (bot["login"], bot["realm"], bot["puppet"]))
    con.execute("DELETE FROM presence WHERE last_seen < datetime('now', ?)",
                (f"-{PRESENCE_TTL_SEC} seconds",))
    con.commit()
    for bot in bots:
        queue = _bot_queues.setdefault(bot["login"], [])
        rows = con.execute(
            "SELECT post.id, post.puppet, post.puppeteer, post.class, post.body, "
            "post.timestamp, u.privs AS author_privs "
            "FROM post LEFT JOIN puppeteer u ON u.login=post.puppeteer "
            "WHERE post.realm=? AND post.id>? ORDER BY post.id",
            (bot["realm"], bot["last_id"])).fetchall()
        # Read pointer advances to the newest post EVERY tick — otherwise the
        # same messages re-queue forever and the bot re-replies to the last
        # message after each cooldown.
        top_id = rows[-1]["id"] if rows else bot["last_id"]
        needle = bot["puppet"].lower()

        # Classify new posts and queue the ones meant for this bot.
        for r in rows:
            if (r["puppeteer"] or "") == bot["login"]:
                continue                                    # never watch own posts
            body = (r["body"] or "")
            low = body.lower()
            directed = f"[[@{needle}]]" in low or f"[[@ {needle}" in low
            mentioned = needle in low
            author_is_bot = (r["author_privs"] == "bot")
            wants = False
            if bot["trigger_mode"] == "addressed":
                wants = directed or mentioned
            else:  # 'all'
                wants = directed or mentioned or not author_is_bot
            if wants:
                sender = r["puppet"] or r["puppeteer"] or "system"
                queue.append({"sender": sender, "body": body, "id": r["id"]})
        # always advance the read pointer; the queue remembers what matters.
        # COMMIT immediately: the LLM call can run for a long time, and an
        # open write transaction would lock the database and block player
        # posts until generation finished.
        con.execute("UPDATE bot SET last_id=? WHERE login=?", (top_id, bot["login"]))
        while len(queue) > BOT_QUEUE_MAX:
            queue.pop(0)                                    # drop oldest overflow
        con.commit()

        # cooldown gate (entrance posts don't count toward it); the queue
        # drains one message per cooldown even when no new posts arrive.
        if bot["last_reply"]:
            gap = con.execute(
                "SELECT (julianday('now') - julianday(?)) * 86400.0 AS s",
                (bot["last_reply"],)).fetchone()["s"] or 0
            if gap < bot["cooldown"]:
                con.commit()
                continue                       # queue stacks; reply when it lapses

        if queue:
            item = queue.pop(0)                             # FIFO: oldest first
            recent = con.execute(
                "SELECT post.id, post.puppet, post.puppeteer, post.body, post.timestamp "
                "FROM post WHERE post.realm=? ORDER BY post.id DESC LIMIT ?",
                (bot["realm"], BOT_CONTEXT_POSTS)).fetchall()
            recent = [dict(r) for r in reversed(recent)]
            for r in recent:
                r["_bot_login"] = bot["login"]
            messages = [
                {"role": "system",
                 "content": (f"{bot['system_prompt']}\n\n"
                             f"You are playing '{bot['puppet']}' in the chat room "
                             f"'{bot['realm']}'.\n"
                             f"Post style: {bot['style'] or 'natural, in-character prose.'}\n"
                             f"Messages may begin with [[@Name]] — that means they are "
                             f"addressed to Name. If a message is addressed to you, "
                             f"respond to that person directly.\n"
                             f"Reply with ONLY the message text — no name prefix, no quotes, "
                             f"no stage directions unless the style calls for them. "
                             f"Keep it under 120 words.\n\n"
                             f"Recent conversation:\n{_bot_transcript(recent, bot['puppet'])}")},
                {"role": "user", "content":
                 (f"{item['sender']} says to you: {item['body']}\n"
                  f"Write your in-character reply to {item['sender']} now.")},
            ]
            try:
                reply = _clean_reply(_lm_chat(messages, bot["model"],
                                              bot["max_tokens"], bot["temperature"], base_url))
                if not reply:
                    messages[-1]["content"] += ("\n(Important: respond now with your "
                                                "in-character chat message — text only.)")
                    reply = _clean_reply(_lm_chat(messages, bot["model"],
                                                  bot["max_tokens"], bot["temperature"],
                                                  base_url))
            except Exception:
                con.commit()
                continue                   # LM Studio down — queue keeps the message
            reply = reply[:2000]
            if reply:
                # Address the reply back to the sender via the Send To marker.
                target = _esc(item["sender"])
                con.execute(
                    "INSERT INTO post (realm, puppet, puppeteer, class, body) "
                    "VALUES (?,?,?,?,?)",
                    (bot["realm"], bot["puppet"], bot["login"], "general",
                     f"[[@{_esc(item['sender'])}]] {reply}"))
                new_reply_id = con.execute(
                    "SELECT COALESCE(MAX(id),0) m FROM post").fetchone()["m"]
                con.execute(
                    "UPDATE bot SET last_id=?, last_reply=datetime('now') WHERE login=?",
                    (max(top_id, new_reply_id), bot["login"]))
        con.commit()
    con.close()


def _nightly_housekeeping():
    """Run once per calendar day: prune chat logs older than the owner's
    retention window (0 = keep forever). Post IDs are monotonic, so clients'
    read cursors stay valid no matter what gets pruned."""
    today = datetime.now().strftime("%Y-%m-%d")
    if db.get_setting("last_log_purge") == today:
        return
    try:
        retention = max(0, int(db.get_setting("log_retention_days", "0") or 0))
    except ValueError:
        retention = 0
    if retention > 0:
        con = db.get_db()
        con.execute("DELETE FROM post WHERE timestamp < datetime('now', ?)",
                    (f"-{retention} days",))
        con.commit()
        con.close()
    db.set_setting("last_log_purge", today)
    print(f"[housekeeping] chat log purge ran (retention: "
          f"{'forever' if retention == 0 else str(retention) + ' days'})")


def _bot_loop():
    while True:
        try:
            _nightly_housekeeping()
            _bot_tick()
        except Exception as exc:
            print(f"[bot worker] error: {exc}")   # visible, not fatal
        time.sleep(BOT_TICK_SEC)


@app.on_event("startup")
def _start_bot_worker():
    threading.Thread(target=_bot_loop, daemon=True).start()


# ---------------------------------------------------------------- admin
ADMIN_NAV = """
<div class="fancy_holder" style="width: 700px">
 <table class="fancy" cellspacing="0">
  <tr><td class="fancy_blank" align="center">
    <a class="MENUB" href="/admin">Overview</a>
    <a class="MENUB" href="/admin/posts">Posts</a>
    <a class="MENUB" href="/admin/users">Users</a>
    <a class="MENUB" href="/admin/realms">Realms</a>
    <a class="MENUB" href="/admin/bots">Bots</a>
    <a class="MENUB" href="/">Back to site</a>
  </td></tr>
 </table>
</div>
"""


def _admin_nav():
    from markupsafe import Markup
    return Markup(ADMIN_NAV)


@app.get("/admin", response_class=HTMLResponse)
def admin(request: Request, user: dict = Depends(require_admin)):
    con = db.get_db()
    stats = {
        "posts": con.execute("SELECT COUNT(*) c FROM post").fetchone()["c"],
        "users": con.execute("SELECT COUNT(*) c FROM puppeteer").fetchone()["c"],
        "realms": con.execute("SELECT COUNT(*) c FROM realm").fetchone()["c"],
        "images": con.execute("SELECT COUNT(*) c FROM gallery").fetchone()["c"],
    }
    con.close()
    retention = db.get_setting("log_retention_days", "0")
    approval_on = db.get_setting("registration_approval") == "1"
    lmurl = db.get_setting("lmstudio_url", "")
    videos_site = db.get_setting("videos_enabled_site", "1") == "1"
    va = {k: db.get_setting(f"video_attr_{k}", d) == "1"
          for k, d in (("controls", "1"), ("autoplay", "0"),
                       ("muted", "1"), ("loop", "0"), ("solo", "0"))}
    return render(request, "admin.html", stats=stats, nav=_admin_nav(),
                  retention=retention, approval_on=approval_on, lmurl=lmurl,
                  videos_site=videos_site, **{f"va_{k}": v for k, v in va.items()})


@app.post("/admin/settings/save")
def admin_settings_save(request: Request, log_retention_days: int = Form(0),
                        registration_approval: str = Form(""),
                        lmstudio_url: str = Form(""),
                        videos_enabled_site: str | None = Form(None),
                        video_attr_controls: str = Form(""),
                        video_attr_autoplay: str = Form(""),
                        video_attr_muted: str = Form(""),
                        video_attr_loop: str = Form(""),
                        video_attr_solo: str = Form(""),
                        user=Depends(require_admin)):
    db.set_setting("log_retention_days", max(0, min(int(log_retention_days), 3650)))
    db.set_setting("registration_approval", "1" if registration_approval else "0")
    # Checkbox semantics: present = on, absent or empty = off. A None/empty
    # default would let FastAPI substitute "1" for empty values, silently
    # re-enabling the toggle.
    db.set_setting("videos_enabled_site", "1" if videos_enabled_site == "1" else "0")
    db.set_setting("video_attr_controls", "1" if video_attr_controls == "1" else "0")
    db.set_setting("video_attr_autoplay", "1" if video_attr_autoplay == "1" else "0")
    db.set_setting("video_attr_muted", "1" if video_attr_muted == "1" else "0")
    db.set_setting("video_attr_loop", "1" if video_attr_loop == "1" else "0")
    db.set_setting("video_attr_solo", "1" if video_attr_solo == "1" else "0")
    url = sanitize(lmstudio_url.strip(), 200)
    db.set_setting("lmstudio_url", url if url.startswith("http") else "")
    return RedirectResponse("/admin", status_code=303)


@app.get("/admin/posts", response_class=HTMLResponse)
def admin_posts(request: Request, user: dict = Depends(require_admin)):
    con = db.get_db()
    realms = con.execute("SELECT name FROM realm ORDER BY name").fetchall()
    rows = {}
    for r in realms:
        rows[r["name"]] = {"d1": 0, "d7": 0, "total": 0, "users24": 0}
    agg = con.execute(
        "SELECT realm, COUNT(*) total, "
        "SUM(CASE WHEN timestamp >= datetime('now','-1 day') THEN 1 ELSE 0 END) d1, "
        "SUM(CASE WHEN timestamp >= datetime('now','-7 day') THEN 1 ELSE 0 END) d7 "
        "FROM post GROUP BY realm").fetchall()
    for r in agg:
        if r["realm"] in rows:
            rows[r["realm"]] = {"d1": r["d1"] or 0, "d7": r["d7"] or 0,
                                "total": r["total"], "users24": 0}
    uagg = con.execute(
        "SELECT realm, COUNT(DISTINCT puppeteer) u FROM post "
        "WHERE timestamp >= datetime('now','-1 day') AND puppeteer IS NOT NULL "
        "GROUP BY realm").fetchall()
    for r in uagg:
        if r["realm"] in rows:
            rows[r["realm"]]["users24"] = r["u"]
    con.close()
    return render(request, "admin_posts.html", rows=rows, nav=_admin_nav())


@app.get("/admin/users", response_class=HTMLResponse)
def admin_users(request: Request, login: str = "", user: dict = Depends(require_admin)):
    con = db.get_db()
    all_users = con.execute("SELECT login, name, privs FROM puppeteer ORDER BY login").fetchall()
    sel = None
    stats = None
    if login:
        sel = con.execute("SELECT * FROM puppeteer WHERE login=?", (login,)).fetchone()
        if sel:
            stats = {
                "puppets": con.execute("SELECT COUNT(*) c FROM puppet WHERE owner=?",
                                       (login,)).fetchone()["c"],
                "realms": con.execute("SELECT name FROM realm WHERE owner=? ORDER BY name",
                                      (login,)).fetchall(),
                "images": con.execute("SELECT COUNT(*) c FROM gallery WHERE owner=?",
                                      (login,)).fetchone()["c"],
                "posts": con.execute("SELECT COUNT(*) c FROM post WHERE puppeteer=?",
                                     (login,)).fetchone()["c"],
            }
    con.close()
    return render(request, "admin_users.html", all_users=all_users, sel=sel,
                  stats=stats, selected=login, nav=_admin_nav())


@app.get("/admin/bots", response_class=HTMLResponse)
def admin_bots(request: Request, user: dict = Depends(require_admin)):
    con = db.get_db()
    bots = con.execute(
        "SELECT b.*, p.tagline, p.avatar, p.description, b.entrances, "
        "(SELECT COUNT(*) FROM post WHERE puppeteer=b.login) posts "
        "FROM bot b LEFT JOIN puppet p ON p.name=b.puppet AND p.owner=b.login "
        "ORDER BY b.login").fetchall()
    realms = con.execute("SELECT name FROM realm ORDER BY name").fetchall()
    con.close()
    return render(request, "admin_bots.html", bots=bots, realms=realms,
                  imported=request.query_params.get("imported", ""), nav=_admin_nav())


@app.post("/admin/bot/create")
def admin_bot_create(request: Request, login: str = Form(...), password: str = Form(...),
                     puppet: str = Form(...), realm: str = Form(...),
                     tagline: str = Form(""), avatar: str = Form(""),
                     description: str = Form(""), entrances: str = Form(""),
                     entrances_enabled: str = Form(""),
                     system_prompt: str = Form(""), style: str = Form(""),
                     trigger_mode: str = Form("all"), cooldown: int = Form(30),
                     model: str = Form(""), max_tokens: int = Form(600),
                     temperature: float = Form(0.9), user=Depends(require_admin)):
    login = sanitize(login, 20).lower()
    if not re.fullmatch(r"[a-z0-9_]{3,20}", login):
        raise HTTPException(400, "Bad bot login")
    con = db.get_db()
    try:
        con.execute(
            "INSERT INTO puppeteer (login, name, password_hash, privs) VALUES (?,?,?,'bot')",
            (login, sanitize(puppet, 40), db.hash_password(password)))
        con.execute(
            "INSERT INTO puppet (name, owner, tagline, avatar, description) VALUES (?,?,?,?,?)",
            (sanitize(puppet, 40), login, sanitize(tagline, 120),
             sanitize(avatar, 200), sanitize(description, 8000)))
        con.execute(
            "INSERT INTO bot (login, puppet, realm, system_prompt, style, trigger_mode, "
            "cooldown, model, entrances, entrances_enabled, max_tokens, temperature, "
            "enabled, last_id) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,? ,0,(SELECT COALESCE(MAX(id),0) FROM post WHERE realm=?))",
            (login, sanitize(puppet, 40), realm, system_prompt[:8000], style[:2000],
             trigger_mode if trigger_mode in ("all", "addressed") else "all",
             max(5, cooldown), model[:120], entrances[:8000],
             1 if entrances_enabled else 0,
             max(16, min(max_tokens, 4096)), max(0.0, min(temperature, 2.0)), realm))
        con.commit()
    finally:
        con.close()
    return RedirectResponse("/admin/bots", status_code=303)


@app.post("/admin/bot/save")
def admin_bot_save(request: Request, login: str = Form(...), puppet: str = Form(...),
                   realm: str = Form(...), tagline: str = Form(""),
                   avatar: str = Form(""), description: str = Form(""),
                   entrances: str = Form(""), entrances_enabled: str = Form(""),
                   system_prompt: str = Form(""), style: str = Form(""),
                   trigger_mode: str = Form("all"), cooldown: int = Form(30),
                   model: str = Form(""), max_tokens: int = Form(600),
                   temperature: float = Form(0.9), user=Depends(require_admin)):
    con = db.get_db()
    con.execute(
        "UPDATE bot SET puppet=?, realm=?, system_prompt=?, style=?, trigger_mode=?, "
        "cooldown=?, model=?, entrances=?, entrances_enabled=?, max_tokens=?, "
        "temperature=? WHERE login=?",
        (sanitize(puppet, 40), realm, system_prompt[:8000], style[:2000],
         trigger_mode if trigger_mode in ("all", "addressed") else "all",
         max(5, cooldown), model[:120], entrances[:8000],
         1 if entrances_enabled else 0,
         max(16, min(max_tokens, 4096)), max(0.0, min(temperature, 2.0)), login))
    # keep the puppet entry (character sheet) in sync
    old = con.execute("SELECT puppet FROM bot WHERE login=?", (login,)).fetchone()
    if old and old["puppet"] != sanitize(puppet, 40):
        con.execute("DELETE FROM puppet WHERE name=? AND owner=?", (old["puppet"], login))
    con.execute(
        "INSERT OR REPLACE INTO puppet (name, owner, tagline, avatar, description) "
        "VALUES (?,?,?,?,?)",
        (sanitize(puppet, 40), login, sanitize(tagline, 120),
         sanitize(avatar, 200), sanitize(description, 8000)))
    con.commit()
    con.close()
    return RedirectResponse("/admin/bots", status_code=303)


@app.get("/admin/bots/export")
def admin_bots_export(request: Request, login: str = "", user=Depends(require_admin)):
    con = db.get_db()
    if login:
        bots = con.execute("SELECT * FROM bot WHERE login=?", (login,)).fetchall()
    else:
        bots = con.execute("SELECT * FROM bot ORDER BY login").fetchall()
    out = []
    for b in bots:
        sheet = con.execute(
            "SELECT tagline, avatar, description FROM puppet WHERE name=? AND owner=?",
            (b["puppet"], b["login"])).fetchone()
        images = con.execute(
            "SELECT filename, is_default FROM puppet_image WHERE owner=? AND puppet=? ORDER BY rowid",
            (b["login"], b["puppet"])).fetchall()
        out.append({
            "login": b["login"], "puppet": b["puppet"], "realm": b["realm"],
            "system_prompt": b["system_prompt"], "style": b["style"],
            "trigger_mode": b["trigger_mode"], "cooldown": b["cooldown"],
            "model": b["model"], "max_tokens": b["max_tokens"],
            "temperature": b["temperature"], "entrances": b["entrances"],
            "sheet": dict(sheet) if sheet else {"tagline": "", "avatar": "", "description": ""},
            "images": [dict(i) for i in images],
        })
    con.close()
    payload = _json.dumps({"format": "ethereal-bots", "version": 1, "bots": out},
                          indent=2, ensure_ascii=False)
    stamp = datetime.now().strftime("%Y%m%d")
    fname = (f"bot-{login}-{stamp}.json" if login else f"bots-{stamp}.json")
    return Response(content=payload, media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.post("/admin/bots/import")
async def admin_bots_import(request: Request, password: str = Form(...),
                            file: UploadFile = File(...), user=Depends(require_admin)):
    raw = (await file.read()).decode("utf-8", errors="replace")
    try:
        data = _json.loads(raw)
    except Exception:
        raise HTTPException(400, "That file is not valid JSON")
    bots = data.get("bots") if isinstance(data, dict) else data
    if not isinstance(bots, list):
        raise HTTPException(400, "No bot data found in that file")
    con = db.get_db()
    restored = 0
    for b in bots[:100]:
        if not isinstance(b, dict) or not b.get("login") or not b.get("puppet"):
            continue
        login = sanitize(str(b["login"]), 20).lower()
        puppet = sanitize(str(b["puppet"]), 40)
        if not login or not puppet:
            continue
        sheet = b.get("sheet") or {}
        con.execute(
            "INSERT OR IGNORE INTO puppeteer (login, name, password_hash, privs) "
            "VALUES (?,?,?,'bot')",
            (login, puppet, db.hash_password(password)))
        con.execute(
            "INSERT OR REPLACE INTO puppet (name, owner, tagline, avatar, description) "
            "VALUES (?,?,?,?,?)",
            (puppet, login, sanitize(str(sheet.get("tagline") or ""), 120),
             sanitize(str(sheet.get("avatar") or ""), 200),
             sanitize(str(sheet.get("description") or ""), 8000)))
        realm_name = sanitize(str(b.get("realm") or ""), 40)
        if realm_name and not con.execute(
                "SELECT 1 FROM realm WHERE name=?", (realm_name,)).fetchone():
            # The bot's room doesn't exist on this site — recreate it (empty)
            # so the bot has a home, independent of any realm name.
            con.execute("INSERT INTO realm (name, description) VALUES (?, '')",
                        (realm_name,))
        con.execute(
            "INSERT OR REPLACE INTO bot (login, puppet, realm, system_prompt, style, "
            "trigger_mode, cooldown, model, entrances, max_tokens, temperature, "
            "enabled, last_id, last_reply) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,0,0,'')",
            (login, puppet, realm_name,
             sanitize(str(b.get("system_prompt") or ""), 8000),
             sanitize(str(b.get("style") or ""), 2000),
             b.get("trigger_mode") if b.get("trigger_mode") in ("all", "addressed") else "all",
             max(5, int(b.get("cooldown") or 30)),
             sanitize(str(b.get("model") or ""), 120),
             sanitize(str(b.get("entrances") or ""), 8000),
             max(16, min(int(b.get("max_tokens") or 600), 4096)),
             max(0.0, min(float(b.get("temperature") or 0.9), 2.0))))
        for im in (b.get("images") or [])[:100]:
            if not isinstance(im, dict) or not im.get("filename"):
                continue
            con.execute(
                "INSERT OR IGNORE INTO puppet_image (owner, puppet, filename, is_default) "
                "VALUES (?,?,?,?)",
                (login, puppet, sanitize(str(im["filename"]), 200),
                 1 if im.get("is_default") else 0))
        restored += 1
    con.commit()
    con.close()
    return RedirectResponse(f"/admin/bots?imported={restored}", status_code=303)


@app.post("/admin/bot/toggle")
def admin_bot_toggle(request: Request, login: str = Form(...), user=Depends(require_admin)):
    con = db.get_db()
    bot = con.execute(
        "SELECT b.enabled, b.realm, b.puppet, b.entrances, b.entrances_enabled, b.last_id, "
        "u.privs FROM bot b JOIN puppeteer u ON u.login=b.login WHERE b.login=?",
        (login,)).fetchone()
    if bot:
        newval = 0 if bot["enabled"] else 1
        if newval:
            # Entrance post: pick one of the pre-written entrances at random and
            # speak it like a player walking in. The bot's read position starts
            # AFTER its own entrance so it never responds to itself.
            # Entrance entries may be room-bound with a 'RoomName :: text'
            # prefix; unprefixed entries apply to any room the bot joins.
            all_entrances = [] if not bot["entrances_enabled"] else \
                [e.strip() for e in re.split(r"\n\s*\n", bot["entrances"] or "") if e.strip()]
            room_bound, global_e = [], []
            for entry in all_entrances:
                m = re.match(r"(.+?)\s*::\s*(.+)", entry, flags=re.S)
                if m and m.group(1).strip().lower() == bot["realm"].strip().lower():
                    room_bound.append(m.group(2).strip())
                elif not m:
                    global_e.append(entry)
            candidates = room_bound or global_e
            new_id = None
            if candidates:
                import random
                text = sanitize(random.choice(candidates), 4000)
                # Entrance posts target the pseudo-target 'Entrance' so other
                # bots (and this bot) ignore them as conversation.
                con.execute(
                    "INSERT INTO post (realm, puppet, puppeteer, class, body) "
                    "VALUES (?,?,?,?,?)",
                    (bot["realm"], bot["puppet"], login, "general",
                     f"[[@Entrance]] {text}"))
                new_id = con.execute("SELECT COALESCE(MAX(id),0) m FROM post").fetchone()["m"]
            top = con.execute("SELECT COALESCE(MAX(id),0) m FROM post").fetchone()["m"]
            con.execute("UPDATE bot SET enabled=?, last_id=? WHERE login=?",
                        (newval, new_id if new_id is not None else top, login))
            con.commit()
            con.close()
            # presence touch opens its own connection — ours must be closed first
            _touch_presence(login, bot["realm"], bot["puppet"])
            return RedirectResponse("/admin/bots", status_code=303)
        else:
            con.execute("UPDATE bot SET enabled=? WHERE login=?", (newval, login))
            con.execute("DELETE FROM presence WHERE login=?", (login,))
    con.commit()
    con.close()
    return RedirectResponse("/admin/bots", status_code=303)


@app.post("/admin/bot/delete")
def admin_bot_delete(request: Request, login: str = Form(...), user=Depends(require_admin)):
    con = db.get_db()
    con.execute("DELETE FROM bot WHERE login=?", (login,))
    con.execute("DELETE FROM puppeteer WHERE login=? AND privs='bot'", (login,))
    con.commit()
    con.close()
    return RedirectResponse("/admin/bots", status_code=303)


@app.post("/admin/realm/create")
def admin_realm_create(request: Request, name: str = Form(...), password: str = Form(""),
                       user=Depends(require_admin)):
    name = sanitize(name, 40)
    con = db.get_db()
    try:
        # New realms inherit the site-level video attribute toggles.
        vattrs = (db.get_setting("video_attr_controls", "1"),
                  db.get_setting("video_attr_autoplay", "0"),
                  db.get_setting("video_attr_muted", "1"),
                  db.get_setting("video_attr_loop", "0"),
                  db.get_setting("video_attr_solo", "0"))
        con.execute(
            "INSERT INTO realm (name, password, font_colors, font_faces, font_sizes, "
            "video_controls, video_autoplay, video_muted, video_loop, video_solo) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (name, password or None,
             "Default=#d8d8ea,Red=#ff6b6b,Gold=#ffd166,Green=#7ee787,Sky=#6fc3c9,Violet=#9d7bd8,Rose=#f39ac0",
             "Georgia=Georgia,serif,Verdana=Verdana,sans-serif,Arial=Arial,sans-serif,"
             "Times New Roman=Times New Roman,serif,Courier New=Courier New,monospace,"
             "Comic Sans MS=Comic Sans MS,cursive",
             "Small=.85em,Normal=1em,Large=1.2em,Huge=1.5em") + vattrs)
        con.commit()
    except Exception:
        con.close()
        return RedirectResponse("/admin/realms?error=exists", status_code=303)
    con.close()
    return RedirectResponse(f"/admin/realms?edit={name}", status_code=303)


@app.get("/admin/realms", response_class=HTMLResponse)
def admin_realms(request: Request, edit: str = "", error: str = "",
                 user: dict = Depends(require_admin)):
    con = db.get_db()
    realms = con.execute("SELECT * FROM realm ORDER BY name").fetchall()
    con.close()
    return render(request, "admin_realms.html", realms=realms, edit=edit,
                  error=error, nav=_admin_nav(), defaults=DEFAULT_TEMPLATES)


@app.post("/admin/realm/save")
def admin_realm_save(request: Request, original: str = Form(""), name: str = Form(...),
                     description: str = Form(""), genre: str = Form("General"),
                     rating: str = Form("PG"), password: str = Form(""),
                     css: str = Form(""), chat_css: str = Form(""),
                     chat_html: str = Form(""), header_image: str = Form(""),
                     banner: str = Form(""), font_colors: str = Form(""),
                     font_faces: str = Form(""), font_sizes: str = Form(""),
                     splash_html: str = Form(""), splitter_html: str = Form(""),
                     post_template: str = Form(""),
                     videos_enabled: str = Form(""),
                     video_controls: str = Form(""), video_autoplay: str = Form(""),
                     video_muted: str = Form(""), video_loop: str = Form(""),
                     video_solo: str = Form(""),
                     owner: str = Form(""), user=Depends(require_admin)):
    con = db.get_db()
    # Unchecked checkbox = field absent = videos OFF in this realm.
    values = (description[:4000], sanitize(genre, 25), sanitize(rating, 5),
              password or None, css[:40000], chat_css[:40000], chat_html[:40000],
              header_image, banner, font_colors[:2000], font_faces[:2000],
              font_sizes[:500], splash_html[:40000], splitter_html[:40000],
              post_template[:40000], sanitize(owner, 40),
              1 if videos_enabled == "1" else 0,
              1 if video_controls == "1" else 0,
              1 if video_autoplay == "1" else 0,
              1 if video_muted == "1" else 0,
              1 if video_loop == "1" else 0,
              1 if video_solo == "1" else 0)
    exists = con.execute("SELECT 1 FROM realm WHERE name=?", (original or name,)).fetchone()
    if original and original != name:
        # Rename: FK cascade is delete-only, so rename with FK checks off and
        # carry the posts across manually. A save must NEVER wipe posts.
        con.execute("PRAGMA foreign_keys = OFF")
        con.execute("UPDATE realm SET name=? WHERE name=?", (sanitize(name, 40), original))
        con.execute("UPDATE post SET realm=? WHERE realm=?", (sanitize(name, 40), original))
        con.execute("UPDATE presence SET realm=? WHERE realm=?", (sanitize(name, 40), original))
        con.execute("PRAGMA foreign_keys = ON")
        con.execute(
            "UPDATE realm SET description=?, genre=?, rating=?, password=?, css=?, "
            "chat_css=?, chat_html=?, header_image=?, banner=?, font_colors=?, "
            "font_faces=?, font_sizes=?, splash_html=?, splitter_html=?, post_template=?, "
            "owner=?, videos_enabled=?, video_controls=?, video_autoplay=?, "
            "video_muted=?, video_loop=?, video_solo=?, tpl_version=tpl_version+1 WHERE name=?",
            values + (sanitize(name, 40),))
    elif exists:
        con.execute(
            "UPDATE realm SET description=?, genre=?, rating=?, password=?, css=?, "
            "chat_css=?, chat_html=?, header_image=?, banner=?, font_colors=?, "
            "font_faces=?, font_sizes=?, splash_html=?, splitter_html=?, post_template=?, "
            "owner=?, videos_enabled=?, video_controls=?, video_autoplay=?, "
            "video_muted=?, video_loop=?, video_solo=?, tpl_version=tpl_version+1 WHERE name=?",
            values + (original,))
    else:
        con.execute(
            "INSERT INTO realm (name, description, genre, rating, password, css, "
            "chat_css, chat_html, header_image, banner, font_colors, font_faces, "
            "font_sizes, splash_html, splitter_html, post_template, owner, "
            "videos_enabled, video_controls, video_autoplay, video_muted, "
            "video_loop, video_solo, tpl_version) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)",
            (sanitize(name, 40),) + values)
    con.commit()
    con.close()
    return RedirectResponse(f"/admin/realms?edit={sanitize(name, 40)}", status_code=303)


@app.get("/realm/{name}/tpl-version")
def realm_tpl_version(request: Request, name: str):
    """Frameset polls this; when the version changes it reloads, so template
    edits apply to open rooms immediately."""
    user = require_user(request)
    con = db.get_db()
    row = con.execute("SELECT tpl_version v FROM realm WHERE name=?", (name,)).fetchone()
    con.close()
    return JSONResponse({"v": row["v"] if row else 0})


@app.post("/admin/realm/delete")
def admin_realm_delete(name: str = Form(...), user=Depends(require_admin)):
    con = db.get_db()
    con.execute("DELETE FROM realm WHERE name=?", (name,))
    con.commit()
    con.close()
    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/user/privs")
def admin_user_privs(request: Request, login: str = Form(...), privs: str = Form(...),
                     user=Depends(require_admin)):
    if privs not in ("user", "mod", "admin", "pending"):
        raise HTTPException(400)
    con = db.get_db()
    con.execute("UPDATE puppeteer SET privs=? WHERE login=?", (privs, login))
    con.commit()
    con.close()
    return RedirectResponse(f"/admin/users?login={login}", status_code=303)


@app.post("/admin/user/delete")
def admin_user_delete(login: str = Form(...), user=Depends(require_admin)):
    if login == user["login"]:
        raise HTTPException(400, "You cannot delete your own account")
    con = db.get_db()
    con.execute("DELETE FROM puppeteer WHERE login=?", (login,))
    con.commit()
    con.close()
    return RedirectResponse("/admin/users", status_code=303)


# ---------------------------------------------------------------- room HTML export
import html as html_lib  # noqa: E402


def _esc(s: str) -> str:
    """Mirror of the browser esc(): & < > only, quotes untouched."""
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _unescape_allowed(text: str) -> str:
    """Restore a small allowlist of formatting tags from escaped text.
    Used for character descriptions AND post bodies."""
    text = re.sub(r"&lt;(/?)(b|i|u|em|strong|center|br|hr)\s*/?&gt;", r"<\1\2>", text, flags=re.I)

    def _font(m):
        # Only color/face/size attributes survive; everything else is dropped.
        keep = []
        for attr in ("color", "face", "size"):
            v = re.search(attr + r'\s*=\s*"([^"]*)"', m.group(1), flags=re.I)
            if v:
                keep.append(f'{attr}="{v.group(1)}"')
        return "<font" + (" " + " ".join(keep) if keep else "") + ">"
    text = re.sub(r"&lt;font([^&]*)&gt;", _font, text, flags=re.I)
    text = re.sub(r"&lt;/font&gt;", "</font>", text, flags=re.I)

    def _span(m):
        style = re.sub(r"javascript:|expression\(|url\(", "", m.group(2), flags=re.I)
        return f'<span style="{style}">'
    text = re.sub(r'&lt;span\s+style=("|&quot;)([^"&]*(?:&(?!gt;)[^"&]*)*)("|&quot;)\s*&gt;',
                  _span, text, flags=re.I)
    text = re.sub(r"&lt;/span&gt;", "</span>", text, flags=re.I)

    def _img(m):
        if re.search(r"javascript:|data:", m.group(2), re.I):
            return m.group(0)
        return f'<img src="{m.group(2)}">'
    text = re.sub(r'&lt;img\s+src=("|&quot;)([^"&]*(?:&(?!gt;)[^"&]*)*)("|&quot;)\s*/?&gt;',
                  _img, text, flags=re.I)

    def _a(m):
        if re.search(r"javascript:|data:", m.group(2), re.I):
            return m.group(0)
        return f'<a href="{m.group(2)}" target="_blank" rel="noopener noreferrer">'
    text = re.sub(r'&lt;a\s+href=("|&quot;)([^"&]*(?:&(?!gt;)[^"&]*)*)("|&quot;)\s*&gt;',
                  _a, text, flags=re.I)
    text = re.sub(r"&lt;/a&gt;", "</a>", text, flags=re.I)
    if not re.search(r"<a\s", text, re.I):
        text = text.replace("</a>", "&lt;/a&gt;")
    return text


def _hide_markers(text: str) -> str:
    """Render [[@Name]] whisper markers as real HTML comments in exports.
    Marker content is already entity-escaped, so "-->" cannot be forged."""
    return re.sub(r"\[\[@([^\]]+)\]\]", r"<!--@\1-->", text)


def _apply_macros(text: str, puppet: str, tagline: str, when: str) -> str:
    name, tag, stamp = _esc(puppet), _esc(tagline), _esc(when)
    for macro, value in (("<<Name>>", name), ("<<Tagline>>", tag), ("<<Datetime>>", stamp)):
        esc_form = _esc(macro)
        text = text.replace(macro, value).replace(esc_form, value)
    return text


def _description_has_all_macros(desc: str) -> bool:
    raw = _esc(desc or "")
    return all((m in raw) or (_esc(m) in raw)
               for m in ("<<Name>>", "<<Tagline>>", "<<Datetime>>"))


def _video_attr_str(realm) -> str:
    """Attribute string for <video> tags, driven by realm-level toggles
    (controls / autoplay / muted / loop). Defaults: controls+muted."""
    def on(col: str, default: bool) -> bool:
        try:
            v = realm[col]
        except (KeyError, IndexError):
            return default
        return default if v is None else int(v) != 0
    attrs = ""
    if on("video_controls", True):
        attrs += " controls"
    if on("video_autoplay", False):
        attrs += " autoplay"
    if on("video_muted", True):
        attrs += " muted"
    if on("video_loop", False):
        attrs += " loop"
    return attrs


def _render_post_static(p: dict, realm, videos_ok: bool = True) -> str:
    """Server-side render of one post, matching the live thread layout."""
    style = ""
    if p.get("color"):
        style += f"color:{p['color']};"
    if p.get("face"):
        style += f"font-family:{p['face']};"
    if p.get("size"):
        style += f"font-size:{p['size']};"
    style_attr = f' style="{style}"' if style else ""
    when = (p["timestamp"] or "").strip()
    alt = " hlt" if p.get("_odd") else ""

    if p.get("puppet"):
        # Image chain: the image chosen for THIS post, then the character's
        # avatar field, then the default from the character's image list.
        av = p.get("image") or p.get("avatar") or p.get("default_image") or ""
        template = (realm.get("post_template") if isinstance(realm, dict) else realm["post_template"]) or ""
        if av and not av.startswith("/") and not re.match(r"^(https?:)?//", av):
            av = "/media/" + av.lstrip("./")
        if av and _is_video(av) and not videos_ok:
            av = ""                              # videos disabled → no media column
        if av and _is_video(av):
            imgcol = (f'<div class="post-imgcol">'
                      f'<video src="{_esc(av)}"{_video_attr_str(realm)} '
                      f'preload="metadata"></video></div>')
        else:
            imgcol = f'<div class="post-imgcol"><img src="{_esc(av)}"></div>' if av else ""
        full = _description_has_all_macros(p.get("description", ""))
        desc = (f'<div class="post-desc">'
                f'{_apply_macros(_unescape_allowed(_esc(p["description"])), p["puppet"], p.get("tagline") or "", when)}'
                f'</div>') if p.get("description") else ""
        tag = (f'<span class="tagline">'
               f'{_apply_macros(_esc(p["tagline"]), p["puppet"], p.get("tagline") or "", when)}'
               f'</span>') if p.get("tagline") else ""
        header = "" if full else (
            f'<div class="post-header"><span class="who">{_esc(p["puppet"])}</span></div>'
            f'<div class="post-sub">{tag}<span class="stamp">{_esc(when)}</span></div>')
        if template:
            # Macro-driven layout, mirroring the live thread renderer.
            style_inner = style_attr[8:-1] if style_attr else ""   # strip style=""
            out = template
            for token, value in (
                ("{{POSTCLASS}}", _esc(f"post general{alt}")),
                ("{{IMAGE}}", imgcol),
                ("{{NAME}}", _esc(p["puppet"])),
                ("{{TAGLINE}}", tag),
                ("{{DATETIME}}", _esc(when)),
                ("{{STYLE}}", style_inner),
                ("{{DESCRIPTION}}", desc),
                ("{{POST}}", _hide_markers(_esc(p["body"]))),
            ):
                out = out.replace(token, value)
            return out
        return (f'<div class="post general{alt}">{imgcol}'
                f'<div class="post-content">{header}{desc}'
                f'<div class="post-body"><span{style_attr}>'
                f'{_hide_markers(_unescape_allowed(_esc(p["body"])))}</span></div>'
                f'</div></div>')
    return (f'<div class="post system"><span class="stamp">{_esc(when)}</span> '
            f'<b class="who">system</b> — <span{_style_sys(p)}>'
            f'{_hide_markers(_unescape_allowed(_esc(p["body"])))}</span></div>')


def _style_sys(p):
    style = ""
    if p.get("color"):
        style += f"color:{p['color']};"
    if p.get("face"):
        style += f"font-family:{p['face']};"
    if p.get("size"):
        style += f"font-size:{p['size']};"
    return f' style="{style}"' if style else ""


def _archive_html(realm, posts) -> str:
    css = _esc(realm["css"] or "")
    videos_ok = (db.get_setting("videos_enabled_site", "1") == "1"
                 and int(realm["videos_enabled"] or 0) != 0)
    odd = False
    body_posts = []
    for p in posts:
        odd = not odd if p.get("class", "general") == "general" else odd
        p = dict(p)
        p["_odd"] = odd
        body_posts.append(_render_post_static(p, realm, videos_ok))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>{_esc(realm['name'])} — archived transcript</title>
<style>
html, body {{ margin:0; background:#0b141b; color:#c6d6df;
  font-family:Verdana,Times,Serif; font-size:10pt; }}
.room-head {{ padding:5px 8px; background:#101d26; border-bottom:1px solid #22394a; }}
.room-head h1 {{ margin:0; font-size:12px; color:#eef5f9; font-family:Verdana; }}
.banner {{ background:#22394a; color:#eef5f9; padding:4px 8px; margin-top:4px;
  font-style:italic; border:1px solid #3d6478; }}
.posts {{ padding:6px 8px; max-width: 60rem; margin: 0 auto; }}
.post {{ min-height:100px; width:98%; text-align:left; padding:4px 6px;
  border:none; margin-bottom:3px; background:transparent; color:#c6d6df;
  display:flex; align-items:stretch; gap:8px; }}
.post-imgcol {{ flex:0 0 auto; max-width:360px; display:flex; align-items:flex-start;
  justify-content:flex-start; border-right:none; padding-right:8px; }}
.post-imgcol img {{ display:block; max-width:360px; width:auto; height:auto; }}
.post-imgcol video {{ display:block; max-width:360px; width:auto; height:auto; }}
.post-content {{ flex:1; min-width:0; display:flex; flex-direction:column;
  align-items:flex-start; text-align:left; }}
.post-header {{ font-size:12px; }}
.post-header .who, .post .who {{ color:#eef5f9; font-weight:bold; }}
.post-sub {{ margin-top:2px; }}
.post-sub .tagline {{ color:#909090; font-style:italic; }}
.post-sub .stamp, .post .stamp {{ color:#3d6478; font-size:9px; font-family:Verdana; }}
.post-desc {{ margin-top:3px; color:#909090; white-space:pre-wrap; }}
.post-body {{ margin-top:4px; white-space:pre-wrap; }}
.post.system {{ background:transparent; color:#d97b7b; font-weight:bold; }}
</style>
{f'<style>{css}</style>' if css else ''}
</head><body>
<div class="room-head"><h1>{_esc(realm['name'])} — archived transcript</h1>
{f'<div class="banner">{_esc(realm["banner"])}</div>' if realm["banner"] else ''}</div>
<div class="posts">{chr(10).join(body_posts)}</div>
</body></html>"""


@app.get("/admin/realm/export")
def admin_realm_export(request: Request, name: str, user=Depends(require_admin)):
    con = db.get_db()
    realm = con.execute("SELECT * FROM realm WHERE name=?", (name,)).fetchone()
    if not realm:
        con.close()
        raise HTTPException(404)
    rows = con.execute(
        "SELECT post.*, post.image, puppet.avatar AS avatar, puppet.tagline AS tagline, "
        "puppet.description AS description FROM post "
        "LEFT JOIN puppet ON puppet.name=post.puppet AND puppet.owner=post.puppeteer "
        "WHERE post.realm=? ORDER BY post.id", (name,)).fetchall()
    con.close()
    html_text = _archive_html(realm, [dict(r) for r in rows])
    safe = re.sub(r"\W+", "_", name).strip("_") or "realm"
    folder = db.ARCHIVE_DIR / safe
    folder.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = f"{safe}_{stamp}.html"
    (folder / fname).write_text(html_text, encoding="utf-8")
    return RedirectResponse(f"/archives/{safe}/{fname}", status_code=303)


@app.post("/admin/realm/clear")
def admin_realm_clear(name: str = Form(...), user=Depends(require_admin)):
    con = db.get_db()
    con.execute("DELETE FROM post WHERE realm=?", (name,))
    con.commit()
    con.close()
    return RedirectResponse("/admin", status_code=303)


@app.get("/health")
def health():
    return {"status": "ok"}