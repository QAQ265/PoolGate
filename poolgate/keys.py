"""key 的生成与哈希：配置里只存哈希，明文只在创建时出现一次。"""
from __future__ import annotations

import hashlib
import secrets


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def hash_password(password: str, salt: str = "") -> str:
    """管理口令的哈希：salt 参与，配置文件里只落哈希，不留明文。"""
    return hashlib.sha256((salt + ":" + password).encode("utf-8")).hexdigest()


def generate_key() -> str:
    return "pg-" + secrets.token_urlsafe(24)
