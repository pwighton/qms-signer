"""Web sessions kept in the service's database (design plan, Step 2).

The browser holds only a random session ID.  Logging out deletes the
session, so a copied cookie stops working at once.  A session lasts a fixed
time from login (30 minutes by default), however active it is; before
login, while the person is sent to Forgejo and back, 10 minutes.  The ID
changes at login, so an ID planted before login is useless afterwards.
"""

import secrets
import time

from flask import g
from flask.sessions import SessionInterface, SessionMixin
from werkzeug.datastructures import CallbackDict

from . import db

ANONYMOUS_S = 600


class ServerSession(CallbackDict, SessionMixin):
    def __init__(self, initial=None, sid=None, new=False, expires=None):
        def on_update(_):
            self.modified = True
        super().__init__(initial, on_update)
        self.sid = sid
        self.new = new
        self.expires = expires
        self.modified = False
        self.destroyed = False
        self.old_sid = None

    def regenerate(self):
        """A new ID, keeping the contents (at login)."""
        self.old_sid, self.sid = self.sid, secrets.token_urlsafe(32)
        self.modified = True

    def destroy(self):
        self.clear()
        self.destroyed = True


class DatabaseSessions(SessionInterface):
    def __init__(self, connect, minutes):
        self.connect = connect
        self.lifetime = minutes * 60

    def _conn(self):
        if "db" not in g:
            g.db = self.connect()
        return g.db

    def open_session(self, app, request):
        sid = request.cookies.get(self.get_cookie_name(app))
        if sid:
            loaded = db.load_session(self._conn(), sid)
            if loaded:
                data, expires = loaded
                return ServerSession(data, sid=sid, expires=expires)
        return ServerSession(sid=secrets.token_urlsafe(32), new=True)

    def save_session(self, app, session, response):
        name = self.get_cookie_name(app)
        kw = dict(domain=self.get_cookie_domain(app),
                  path=self.get_cookie_path(app))
        conn = self._conn()
        if session.old_sid:
            db.delete_session(conn, session.old_sid)
        if session.destroyed or (not session and not session.new):
            db.delete_session(conn, session.sid)
            response.delete_cookie(name, **kw)
            return
        if not session or not session.modified:
            return
        if "login_at" in session:
            expires = session["login_at"] + self.lifetime
        else:
            expires = session.expires or time.time() + ANONYMOUS_S
        db.save_session(conn, session.sid, dict(session), expires)
        response.set_cookie(
            name, session.sid, httponly=True,
            secure=self.get_cookie_secure(app),
            samesite=self.get_cookie_samesite(app), **kw)
