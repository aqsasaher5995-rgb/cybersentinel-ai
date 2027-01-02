"""Login tokens (JWT, signed with HS256). The token only says WHO you are; your role is read from the database
on every request, so removing a user or changing a role takes effect immediately."""
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

import jwt

from app import store
from app.core import config

_secret = None


def _get_secret() -> str:
    global _secret
    if _secret:
        return _secret
    if config.JWT_SECRET:
        _secret = config.JWT_SECRET
    else:
        rec = store.get("config", "jwt_secret")
        if not rec:
            rec = {"value": secrets.token_urlsafe(48)}
            store.save("config", "jwt_secret", rec)
        _secret = rec["value"]
    return _secret


def password_stamp(password_hash: str) -> str:
    """Changes whenever the password does, so older tokens stop working. Reveals nothing about the hash."""
    return hmac.new(_get_secret().encode(), password_hash.encode(), hashlib.sha256).hexdigest()[:32]


def create_token(username: str, password_hash: str) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": username, "pv": password_stamp(password_hash), "iat": now, "exp": now + timedelta(hours=config.TOKEN_HOURS)},
                      _get_secret(), algorithm="HS256")


def read_token(token: str):
    """Return the claims of a valid, unexpired token, or None."""
    try:
        return jwt.decode(token, _get_secret(), algorithms=["HS256"], options={"require": ["exp", "sub", "pv"]})
    except jwt.PyJWTError:
        return None
