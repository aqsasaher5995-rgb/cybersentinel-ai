import hmac

from fastapi import Depends, Header, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.auth import users
from app.auth.tokens import password_stamp, read_token
from app.core import config

bearer = HTTPBearer(auto_error=False)
_401 = {"WWW-Authenticate": "Bearer"}


def get_current_user(creds: HTTPAuthorizationCredentials = Depends(bearer)) -> dict:
    if not creds:
        raise HTTPException(401, "Login required", headers=_401)
    claims = read_token(creds.credentials)
    user = users.get_user(claims["sub"]) if claims else None
    if not user or not hmac.compare_digest(str(claims["pv"]).encode(), password_stamp(user["password_hash"]).encode()):
        raise HTTPException(401, "Session expired or invalid. Please log in again.", headers=_401)
    return user


def require_admin(user: dict = Depends(get_current_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(403, "Admin access required")
    return user


def require_simulator(user: dict = Depends(get_current_user)) -> dict:
    """Admins may always run simulated attacks. In public demo mode, analysts may too."""
    if user["role"] == "admin" or (config.DEMO_MODE and user["role"] == "analyst"):
        return user
    raise HTTPException(403, "Admin access required")


def require_ingest(x_ingest_key: str = Header(default=""),
                   creds: HTTPAuthorizationCredentials = Depends(bearer)) -> dict:
    """Events may come from the log agent (secret key) or from a logged-in admin."""
    if config.INGEST_KEY and x_ingest_key and hmac.compare_digest(x_ingest_key.encode(), config.INGEST_KEY.encode()):
        return {"username": "agent", "role": "agent"}
    return require_admin(get_current_user(creds))
