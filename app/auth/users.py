import re
from datetime import datetime, timezone

from app import store
from app.auth.passwords import hash_password

ROLES = ("admin", "analyst")
USERNAME = re.compile(r"[a-z0-9_.-]{3,32}")


class UserError(ValueError):
    pass


def public(u: dict) -> dict:
    return {"username": u["username"], "role": u["role"], "created_at": u.get("created_at")}


def check_password_rules(password: str):
    if not 10 <= len(password) <= 128:
        raise UserError("Password must be 10 to 128 characters")


def get_user(username: str):
    return store.get("user", (username or "").strip().lower())


def list_users():
    return sorted((public(u) for u in store.all("user", 1000)), key=lambda u: u["username"])


def create_user(username: str, password: str, role: str, created_by: str = "cli") -> dict:
    username = (username or "").strip().lower()
    if not USERNAME.fullmatch(username):
        raise UserError("Username must be 3-32 characters: letters, numbers, dot, dash or underscore")
    if role not in ROLES:
        raise UserError("Role must be admin or analyst")
    check_password_rules(password)
    if get_user(username):
        raise UserError("That username is already taken")
    user = {"username": username, "role": role, "password_hash": hash_password(password),
            "created_at": datetime.now(timezone.utc).isoformat(), "created_by": created_by}
    store.save("user", username, user)
    return public(user)


def set_password(username: str, new_password: str):
    check_password_rules(new_password)
    user = get_user(username)
    user["password_hash"] = hash_password(new_password)
    store.save("user", user["username"], user)


def delete_user(username: str):
    with store._lock:
        store._db.execute("DELETE FROM records WHERE kind='user' AND id=?", (username.strip().lower(),))
        store._db.commit()


def admin_count() -> int:
    return sum(1 for u in store.all("user", 1000) if u["role"] == "admin")
