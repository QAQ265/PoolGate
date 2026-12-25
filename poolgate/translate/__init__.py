"""协议互转的对外门面：app.py 只认这几个入口。

客户端协议与上游协议一致时什么都不做（原样透传）；不一致时才转换。
"""
from __future__ import annotations

import json

from .anthropic_to_openai import (OpenAIToAnthropicStream, anthropic_request_to_openai,
                                  openai_error_to_anthropic, openai_response_to_anthropic)
from .common import estimate_tokens
from .openai_to_anthropic import (AnthropicToOpenAIStream, anthropic_error_to_openai,
                                  anthropic_response_to_openai, openai_request_to_anthropic)

__all__ = ["build_upstream_request", "estimate_tokens", "make_stream_translator", "response_dict",
           "translate_body"]


def build_upstream_request(client_protocol: str, upstream_protocol: str, payload: dict, *,
                           inject_stream_usage: bool = False) -> dict:
    if client_protocol == upstream_protocol:
        return payload
    if upstream_protocol == "openai":
        return anthropic_request_to_openai(payload, inject_stream_usage=inject_stream_usage)
    return openai_request_to_anthropic(payload)


def translate_body(client_protocol: str, upstream_protocol: str, status: int, body: bytes,
                   model: str = "") -> bytes:
    """把上游的非流式响应体转成客户端协议；status >= 400 时转的是错误体。"""
    if client_protocol == upstream_protocol:
        return body
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        payload = None
    fallback = body[:500].decode("utf-8", "replace")
    if status >= 400 or not isinstance(payload, dict):
        to_client_error = openai_error_to_anthropic if client_protocol == "anthropic" else anthropic_error_to_openai
        out = to_client_error(status if status >= 400 else 502, payload, fallback)
    elif client_protocol == "anthropic":
        out = openai_response_to_anthropic(payload, model)
    else:
        out = anthropic_response_to_openai(payload, model)
    return json.dumps(out, ensure_ascii=False).encode("utf-8")


def response_dict(client_protocol: str, upstream_protocol: str, status: int, body: bytes,
                  model: str = "") -> dict:
    """translate_body 的字典版本：方便调用方在返回前继续加工（例如合并 n>1 的候选）。"""
    raw = translate_body(client_protocol, upstream_protocol, status, body, model)
    try:
        value = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def make_stream_translator(client_protocol: str, upstream_protocol: str, model: str):
    """返回流式转换器；两边协议一致时返回 None（调用方原样透传）。"""
    if client_protocol == upstream_protocol:
        return None
    return OpenAIToAnthropicStream(model) if client_protocol == "anthropic" else AnthropicToOpenAIStream(model)
