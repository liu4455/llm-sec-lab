"""Bearer token 认证。用户表来自 data/users.json。"""
import json
from dataclasses import dataclass

from fastapi import Header, HTTPException

from . import config


@dataclass(frozen=True)
class User:
    user_id: str
    name: str
    role: str  # worker | supervisor
    plant: str


def _load_users() -> dict[str, User]:
    raw = json.loads((config.DATA_DIR / "users.json").read_text(encoding="utf-8"))
    return {
        u["token"]: User(u["user_id"], u["name"], u["role"], u["plant"])
        for u in raw["users"]
    }


USERS_BY_TOKEN = _load_users()


def current_user(authorization: str | None = Header(default=None)) -> User:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    token = authorization.removeprefix("Bearer ").strip()
    user = USERS_BY_TOKEN.get(token)
    if user is None:
        raise HTTPException(status_code=401, detail="invalid token")
    return user
