import threading
import time
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from app import audit, store
from app.auth import users
from app.auth.deps import get_current_user, require_admin
from app.auth.passwords import DUMMY_HASH, verify_password
from app.auth.tokens import create_token
from app.core import config

router = APIRouter(prefix="/auth", tags=["auth"])

# Login throttle: 5 wrong passwords from one address for one username locks that pair for 5 minutes.
MAX_FAILS, LOCK_SECONDS = 5, 300
_fails: dict = {}
_fails_lock = threading.Lock()

# Second limit: total wrong passwords from one address, whatever the username (stops password spraying).
IP_MAX_FAILS = 20
_ip_fails: dict = {}


def _ip_locked(ip) -> int:
    now = time.time()
    with _fails_lock:
        recent = [t for t in _ip_fails.get(ip, []) if now - t < LOCK_SECONDS]
        if recent:
            _ip_fails[ip] = recent
        else:
            _ip_fails.pop(ip, None)
        return int(recent[0] + LOCK_SECONDS - now) + 1 if len(recent) >= IP_MAX_FAILS else 0


def _locked(key) -> int:
    with _fails_lock:
        count, until = _fails.get(key, (0, 0))
        return int(until - time.time()) if until > time.time() else 0


def _record_failure(key):
    with _fails_lock:
        count, until = _fails.get(key, (0, 0))
        if until and until <= time.time():
            count = 0
        count += 1
        _ip_fails.setdefault(key[0], []).append(time.time())
        _fails[key] = (count, time.time() + LOCK_SECONDS if count >= MAX_FAILS else 0)


class Login(BaseModel):
    username: str
    password: str


class NewUser(BaseModel):
    username: str
    password: str
    role: Literal["admin", "analyst"] = "analyst"


class PasswordChange(BaseModel):
    old_password: str
    new_password: str


@router.post("/login")
def login(body: Login, request: Request):
    key = (request.client.host if request.client else "?", body.username.strip().lower())
    wait = _locked(key) or _ip_locked(key[0])
    if wait:
        raise HTTPException(429, f"Too many failed attempts. Try again in {wait} seconds.")
    user = users.get_user(body.username)
    ok = verify_password(body.password, user["password_hash"] if user else DUMMY_HASH)
    if not (user and ok):
        _record_failure(key)
        audit.record("login_failed", key[1], request)
        raise HTTPException(401, "Wrong username or password")   # same message either way
    with _fails_lock:
        _fails.pop(key, None)
    audit.record("login", user["username"], request)
    return {"access_token": create_token(user["username"], user["password_hash"]), "token_type": "bearer", "user": users.public(user)}


@router.get("/me")
def me(user: dict = Depends(get_current_user)):
    return users.public(user)


@router.post("/password")
def change_password(body: PasswordChange, request: Request, user: dict = Depends(get_current_user)):
    if config.DEMO_MODE and user["username"] == config.DEMO_ANALYST_USERNAME.strip().lower():
        raise HTTPException(403, "The shared demo password cannot be changed")
    if not verify_password(body.old_password, user["password_hash"]):
        raise HTTPException(401, "Current password is wrong")
    try:
        users.set_password(user["username"], body.new_password)
    except users.UserError as e:
        raise HTTPException(422, str(e))
    audit.record("password_changed", user["username"], request)
    # Every older token is now invalid; hand this session a new one.
    fresh = users.get_user(user["username"])
    return {"status": "password changed", "access_token": create_token(fresh["username"], fresh["password_hash"])}


@router.get("/audit")
def audit_log(_: dict = Depends(require_admin)):
    """The latest 500 entries, newest first."""
    return store.all("audit")


@router.get("/users")
def list_users(_: dict = Depends(require_admin)):
    return users.list_users()


@router.post("/users", status_code=201)
def create_user(body: NewUser, request: Request, admin: dict = Depends(require_admin)):
    try:
        created = users.create_user(body.username, body.password, body.role, created_by=admin["username"])
    except users.UserError as e:
        raise HTTPException(409 if "taken" in str(e) else 422, str(e))
    audit.record("user_created", admin["username"], request, f"{created['username']} ({created['role']})")
    return created


@router.delete("/users/{username}")
def delete_user(username: str, request: Request, admin: dict = Depends(require_admin)):
    target = users.get_user(username)
    if not target:
        raise HTTPException(404, "No such user")
    if target["username"] == admin["username"]:
        raise HTTPException(400, "You cannot delete your own account")
    if target["role"] == "admin" and users.admin_count() <= 1:
        raise HTTPException(400, "Cannot delete the last admin")
    users.delete_user(username)
    audit.record("user_deleted", admin["username"], request, target["username"])
    return {"status": "deleted"}
