"""Login tokens (JWT, signed with HS256). The token only says WHO you are; your role is read from the database
on every request, so removing a user or changing a role takes effect immediately."""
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


def create_token(username: str) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": username, "iat": now, "exp": now + timedelta(hours=config.TOKEN_HOURS)},
                      _get_secret(), algorithm="HS256")


def read_token(token: str):
    """Return the username inside a valid, unexpired token, or None."""
    try:
        return jwt.decode(token, _get_secret(), algorithms=["HS256"], options={"require": ["exp", "sub"]})["sub"]
    except jwt.PyJWTError:
        return None
