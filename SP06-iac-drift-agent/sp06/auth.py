"""Login and roles. Each role can do only its own actions; the server decides who the caller is.

Users live in users.json (never committed). Passwords are stored only as salted scrypt hashes.
"""
from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

from fastapi import Depends, HTTPException, Request

from .config import ROOT

ROLES = ("requester", "approver", "admin")
COOKIE = "sp06_session"
SESSION_SECONDS = 8 * 3600
MAX_FAILURES, LOCK_SECONDS = 5, 300
MIN_PASSWORD = 10
_NAME = re.compile(r"^[a-z][a-z0-9._-]{2,31}$")


@dataclass(frozen=True)
class User:
    name: str
    role: str


def users_file() -> Path:
    return Path(os.environ.get("SP06_USERS_FILE") or ROOT / "users.json")


def _hash(password: str, salt: bytes) -> str:
    return hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1).hex()


def _load() -> dict:
    p = users_file()
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def add_user(name: str, role: str, password: str) -> None:
    if not _NAME.match(name):
        raise ValueError("name must be 3-32 characters: lower-case letters, digits, . _ - and start with a letter")
    if role not in ROLES:
        raise ValueError(f"role must be one of {', '.join(ROLES)}")
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"password must have at least {MIN_PASSWORD} characters")
    users, salt = _load(), secrets.token_bytes(16)
    users[name] = {"role": role, "salt": salt.hex(), "hash": _hash(password, salt)}
    p = users_file()
    p.write_text(json.dumps(users, indent=2), encoding="utf-8", newline="\n")
    p.chmod(0o600)


def add_user_interactive(name: str, role: str) -> int:
    password = getpass.getpass(f"Password for {name} (not shown): ")
    if password != getpass.getpass("Repeat password: "):
        print("Passwords do not match. Nothing was saved.")
        return 2
    try:
        add_user(name, role, password)
    except ValueError as e:
        print(f"Not saved: {e}")
        return 2
    print(f"Saved user {name} with role {role}.")
    return 0


class Sessions:
    """In-memory sessions: restarting the server signs everybody out."""

    def __init__(self, clock=time.time):
        self.clock, self._live, self._fails = clock, {}, {}

    def login(self, name: str, password: str) -> tuple[str, User]:
        now = self.clock()
        fails = [t for t in self._fails.get(name, []) if now - t < LOCK_SECONDS]
        if len(fails) >= MAX_FAILURES:
            raise HTTPException(429, "too many failed logins; wait five minutes")
        rec = _load().get(name)
        # Hash even for unknown names, so timing does not reveal which users exist.
        got = _hash(password, bytes.fromhex(rec["salt"]) if rec else b"\0" * 16)
        if not rec or not hmac.compare_digest(got, rec["hash"]):
            if rec:
                self._fails[name] = fails + [now]
            raise HTTPException(401, "wrong user name or password")
        self._fails.pop(name, None)
        token = secrets.token_urlsafe(32)
        self._live[token] = (User(name, rec["role"]), now + SESSION_SECONDS)
        return token, self._live[token][0]

    def user(self, token: str | None) -> User | None:
        user, expires = self._live.get(token or "", (None, 0))
        if user and self.clock() > expires:
            self._live.pop(token, None)
            return None
        return user

    def logout(self, token: str | None) -> None:
        self._live.pop(token or "", None)


sessions = Sessions()


def current_user(request: Request) -> User:
    user = sessions.user(request.cookies.get(COOKIE))
    if user is None:
        raise HTTPException(401, "login required")
    return user


def require(*roles: str):
    def check(user: User = Depends(current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(403, f"role '{user.role}' cannot do this; needs {' or '.join(roles)}")
        return user
    return check
