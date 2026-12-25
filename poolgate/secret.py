"""凭据解析：配置里的敏感字段可以写成 env:变量名 或 dpapi:密文，避免明文落盘。

dpapi: 用 Windows 自带的 DPAPI 加密，只有同一台机器上的同一用户能解开。
"""
from __future__ import annotations

import base64
import ctypes
import os
import sys


class SecretError(Exception):
    """凭据解不出来（环境变量没设、密文损坏、平台不支持等）。"""


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_ulong), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _make_blob(data: bytes) -> tuple[_Blob, ctypes.Array]:
    buf = ctypes.create_string_buffer(data, len(data))
    return _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def _dpapi_libs():
    if sys.platform != "win32":
        raise SecretError("DPAPI 只在 Windows 上可用")
    from ctypes import windll

    return windll.crypt32, windll.kernel32


def protect(secret: str) -> str:
    """把明文加密成 dpapi:<base64>，可直接写进配置。"""
    if not secret:
        raise SecretError("要加密的内容不能为空")
    crypt32, kernel32 = _dpapi_libs()
    in_blob, _buf = _make_blob(secret.encode("utf-8"))
    out = _Blob()
    if not crypt32.CryptProtectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out)):
        raise SecretError("CryptProtectData 失败")
    try:
        raw = ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)
    return "dpapi:" + base64.b64encode(raw).decode("ascii")


def unprotect(text: str) -> str:
    if not text.startswith("dpapi:"):
        raise SecretError("不是 dpapi: 开头的密文")
    try:
        raw = base64.b64decode(text[6:].strip(), validate=True)
    except Exception as exc:  # noqa: BLE001 —— base64 报错类型随版本不同，统一转成 SecretError
        raise SecretError(f"dpapi 密文不是合法 base64：{exc}") from exc
    crypt32, kernel32 = _dpapi_libs()
    in_blob, _buf = _make_blob(raw)
    out = _Blob()
    if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out)):
        raise SecretError("DPAPI 解密失败（密文不是本机本用户加密的，或已损坏）")
    try:
        plain = ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SecretError(f"DPAPI 解密结果不是 UTF-8：{exc}") from exc


def resolve(value: object, where: str, *, allow_empty: bool = False) -> str:
    """把配置里的凭据字段解析成明文。

    支持三种写法：env:变量名、dpapi:密文、普通字符串（兼容旧配置）。
    """
    if value is None or value == "":
        if allow_empty:
            return ""
        raise SecretError(f"{where} 不能为空")
    if not isinstance(value, str):
        raise SecretError(f"{where} 必须是字符串")
    text = value.strip()
    if text.startswith("env:"):
        name = text[4:].strip()
        if not name:
            raise SecretError(f"{where} 的 env: 后面要写环境变量名")
        resolved = os.environ.get(name, "")
        if not resolved:
            raise SecretError(f"{where} 引用的环境变量 {name} 未设置或为空")
        return resolved
    if text.startswith("dpapi:"):
        try:
            return unprotect(text)
        except SecretError as exc:
            raise SecretError(f"{where} 解密失败：{exc}") from exc
    return text
