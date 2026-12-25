"""两个转换方向共用的小工具。"""
from __future__ import annotations

import json
import uuid

_ANTHROPIC_ERROR_TYPES = {400: "invalid_request_error", 401: "authentication_error", 403: "permission_error",
                          404: "not_found_error", 413: "request_too_large", 429: "rate_limit_error",
                          500: "api_error", 529: "overloaded_error"}
_OPENAI_ERROR_TYPES = {400: "invalid_request_error", 401: "authentication_error", 403: "permission_error",
                       404: "not_found_error", 413: "invalid_request_error", 429: "rate_limit_error",
                       500: "api_error"}


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:24]}"


def as_int(value: object, default: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return int(value)


def flatten_text(content: object) -> str:
    """把「字符串或内容块数组」压成纯文本。"""
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""
    parts = []
    for block in content:
        if isinstance(block, str):
            parts.append(block)
        elif isinstance(block, dict) and block.get("type") in ("text", "input_text", "output_text"):
            parts.append(block.get("text") or "")
    return "\n".join(part for part in parts if part)


def loads_arguments(raw: object) -> dict:
    """OpenAI 的 arguments 是字符串，Anthropic 的 input 是对象。"""
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        return {"__raw__": raw}
    return value if isinstance(value, dict) else {"value": value}


def error_message(payload: object, fallback: str = "") -> str:
    if isinstance(payload, dict):
        error = payload.get("error")
        if isinstance(error, dict) and error.get("message"):
            return str(error["message"])
        if isinstance(error, str) and error:
            return error
        if payload.get("message"):
            return str(payload["message"])
    return fallback or "upstream error"


def anthropic_error_body(status: int, message: str) -> dict:
    return {"type": "error",
            "error": {"type": _ANTHROPIC_ERROR_TYPES.get(status, "api_error"), "message": message}}


def openai_error_body(status: int, message: str) -> dict:
    return {"error": {"message": message, "type": _OPENAI_ERROR_TYPES.get(status, "api_error"), "code": None}}


def estimate_tokens(payload: object) -> int:
    """粗略估算 token 数（字符数 / 4）。只用于 /v1/messages/count_tokens，不是精确计数。"""
    return max(1, len(_collect_text(payload)) // 4)


def _collect_text(value: object) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return "".join(_collect_text(item) for item in value.values())
    if isinstance(value, list):
        return "".join(_collect_text(item) for item in value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return ""
