"""客户端说 Anthropic、上游说 OpenAI 时的转换。

请求：Anthropic Messages → OpenAI Chat Completions
响应：OpenAI Chat Completions → Anthropic Messages（非流式与事件流）
"""
from __future__ import annotations

import json

from ..sse import SseReader, format_event
from .common import (anthropic_error_body, as_int, error_message, flatten_text, loads_arguments, new_id)

_STOP_REASONS = {"stop": "end_turn", "length": "max_tokens", "tool_calls": "tool_use",
                 "function_call": "tool_use", "content_filter": "end_turn"}


def anthropic_request_to_openai(payload: dict, *, inject_stream_usage: bool = False) -> dict:
    messages: list[dict] = []
    system = flatten_text(payload.get("system"))
    if system:
        messages.append({"role": "system", "content": system})
    for message in payload.get("messages") or []:
        if not isinstance(message, dict):
            continue
        content = message.get("content")
        if isinstance(content, str):
            messages.append({"role": message.get("role"), "content": content})
        elif isinstance(content, list):
            if message.get("role") == "assistant":
                messages.append(_assistant_message(content))
            else:
                messages.extend(_user_messages(content))

    out: dict = {"model": payload.get("model"), "messages": messages}
    if payload.get("max_tokens") is not None:
        out["max_tokens"] = payload["max_tokens"]
    for name in ("temperature", "top_p", "top_k"):
        if payload.get(name) is not None:
            out[name] = payload[name]
    if payload.get("stop_sequences"):
        out["stop"] = payload["stop_sequences"]
    if payload.get("stream"):
        out["stream"] = True
    if payload.get("response_format") is not None:
        out["response_format"] = payload["response_format"]  # 非标准扩展：原样带给上游
    tools = _tools(payload.get("tools"))
    if tools:
        out["tools"] = tools
    _apply_tool_choice(payload.get("tool_choice"), out)
    if out.get("stream") and inject_stream_usage:
        out["stream_options"] = {"include_usage": True}
    return out


def _assistant_message(blocks: list) -> dict:
    texts, thinking, tool_calls = [], [], []
    for block in blocks:
        if not isinstance(block, dict):
            continue
        kind = block.get("type")
        if kind == "text":
            if block.get("text"):
                texts.append(block["text"])
        elif kind == "thinking":
            if block.get("thinking"):
                thinking.append(block["thinking"])
        elif kind == "tool_use":
            tool_calls.append({
                "id": block.get("id") or new_id("call"),
                "type": "function",
                "function": {"name": block.get("name") or "",
                             "arguments": json.dumps(block.get("input") or {}, ensure_ascii=False)},
            })
    entry = {"role": "assistant", "content": "\n".join(texts) or None}
    if thinking:
        entry["reasoning_content"] = "\n".join(thinking)
    if tool_calls:
        entry["tool_calls"] = tool_calls
    return entry


def _user_messages(blocks: list) -> list[dict]:
    """tool_result 必须紧跟在带 tool_calls 的 assistant 之后，所以先出 tool 消息、再出用户内容。"""
    tool_messages, parts = [], []
    for block in blocks:
        if not isinstance(block, dict):
            continue
        kind = block.get("type")
        if kind == "tool_result":
            tool_messages.append({"role": "tool", "tool_call_id": block.get("tool_use_id") or "",
                                  "content": flatten_text(block.get("content"))})
        elif kind == "text":
            if block.get("text"):
                parts.append({"type": "text", "text": block["text"]})
        elif kind == "image":
            url = _image_url(block.get("source"))
            if url:
                parts.append({"type": "image_url", "image_url": {"url": url}})
    out = list(tool_messages)
    if len(parts) == 1 and parts[0]["type"] == "text":
        out.append({"role": "user", "content": parts[0]["text"]})
    elif parts:
        out.append({"role": "user", "content": parts})
    return out


def _image_url(source: object) -> str:
    if not isinstance(source, dict):
        return ""
    if source.get("type") == "base64":
        return f"data:{source.get('media_type') or 'image/png'};base64,{source.get('data') or ''}"
    if source.get("type") == "url":
        return str(source.get("url") or "")
    return ""


def _tools(tools: object) -> list[dict]:
    out = []
    for tool in tools or []:
        if not isinstance(tool, dict) or not tool.get("name"):
            continue
        out.append({"type": "function", "function": {
            "name": tool["name"],
            "description": tool.get("description") or "",
            "parameters": tool.get("input_schema") or {"type": "object", "properties": {}},
        }})
    return out


def _apply_tool_choice(choice: object, out: dict) -> None:
    if not isinstance(choice, dict):
        return
    kind = choice.get("type")
    if kind == "auto":
        out["tool_choice"] = "auto"
    elif kind == "any":
        out["tool_choice"] = "required"
    elif kind == "none":
        out["tool_choice"] = "none"
    elif kind == "tool":
        out["tool_choice"] = {"type": "function", "function": {"name": choice.get("name")}}
    if choice.get("disable_parallel_tool_use"):
        out["parallel_tool_calls"] = False


def openai_response_to_anthropic(payload: dict, model: str = "") -> dict:
    choices = payload.get("choices") or []
    choice = choices[0] if choices and isinstance(choices[0], dict) else {}
    message = choice.get("message") if isinstance(choice.get("message"), dict) else {}
    content: list[dict] = []
    reasoning = message.get("reasoning_content")
    if not isinstance(reasoning, str):
        reasoning = message.get("reasoning")
    if isinstance(reasoning, str) and reasoning:
        content.append({"type": "thinking", "thinking": reasoning, "signature": ""})
    text = message.get("content")
    if isinstance(text, list):
        text = flatten_text(text)
    if text:
        content.append({"type": "text", "text": text})
    tool_calls = [call for call in message.get("tool_calls") or [] if isinstance(call, dict)]
    for call in tool_calls:
        function = call.get("function") if isinstance(call.get("function"), dict) else {}
        content.append({"type": "tool_use", "id": call.get("id") or new_id("toolu"),
                        "name": function.get("name") or "", "input": loads_arguments(function.get("arguments"))})
    if not content:
        content.append({"type": "text", "text": ""})
    usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
    return {
        "id": _message_id(payload.get("id")),
        "type": "message",
        "role": "assistant",
        "model": payload.get("model") or model,
        "content": content,
        "stop_reason": "tool_use" if tool_calls else _STOP_REASONS.get(choice.get("finish_reason"), "end_turn"),
        "stop_sequence": None,
        "usage": {"input_tokens": as_int(usage.get("prompt_tokens")),
                  "output_tokens": as_int(usage.get("completion_tokens"))},
    }


def openai_error_to_anthropic(status: int, payload: object, fallback: str = "") -> dict:
    return anthropic_error_body(status, error_message(payload, fallback))


def _message_id(raw: object) -> str:
    text = str(raw or "")
    for prefix in ("chatcmpl-", "chat-"):
        if text.startswith(prefix):
            return "msg_" + text[len(prefix):]
    return text or new_id("msg")


class OpenAIToAnthropicStream:
    """把 OpenAI 的增量块翻成 Anthropic 的事件序列。

    事件顺序：message_start → (content_block_start / delta* / stop)* → message_delta → message_stop。
    usage 可能在 finish_reason 之后的独立块里才到，所以收尾两个事件等到 [DONE] 或流结束再发。
    """

    def __init__(self, model: str):
        self.model = model
        self._reader = SseReader()
        self._out: list[bytes] = []
        self._started = False
        self._stopped = False
        self._message_id = ""
        self._open_index: int | None = None
        self._open_kind: str | None = None
        self._next_index = 0
        self._tool_blocks: dict[int, int] = {}  # OpenAI tool_calls 下标 → Anthropic 内容块下标
        self._finish_reason: str | None = None
        self._usage: dict = {}

    def feed(self, chunk: bytes) -> bytes:
        self._out = []
        for _event, data in self._reader.feed(chunk):
            self._data(data)
        return b"".join(self._out)

    def close(self) -> bytes:
        self._out = []
        for _event, data in self._reader.flush():
            self._data(data)
        self._start()
        self._finish()
        return b"".join(self._out)

    def _data(self, data: str) -> None:
        if data == "[DONE]":
            self._start()
            self._finish()
            return
        try:
            payload = json.loads(data)
        except json.JSONDecodeError:
            return
        if not isinstance(payload, dict):
            return
        if payload.get("error"):
            self._start()
            self._emit("error", {"type": "error",
                                 "error": {"type": "api_error", "message": error_message(payload)}})
            self._stopped = True
            return
        if payload.get("id") and not self._message_id:
            self._message_id = _message_id(payload["id"])
        usage = payload.get("usage")
        if isinstance(usage, dict):
            self._usage.update({k: v for k, v in usage.items()
                                if isinstance(v, (int, float)) and not isinstance(v, bool)})
        self._start(payload.get("model"))
        for choice in payload.get("choices") or []:
            if not isinstance(choice, dict):
                continue
            delta = choice.get("delta") if isinstance(choice.get("delta"), dict) else {}
            reasoning = delta.get("reasoning_content")
            if not isinstance(reasoning, str):
                reasoning = delta.get("reasoning")
            if reasoning:
                self._thinking_delta(reasoning)
            text = delta.get("content")
            if isinstance(text, list):
                text = flatten_text(text)
            if text:
                self._text_delta(text)
            for call in delta.get("tool_calls") or []:
                if isinstance(call, dict):
                    self._tool_delta(call)
            if choice.get("finish_reason"):
                self._finish_reason = choice["finish_reason"]
                self._close_block()

    def _start(self, model: str | None = None) -> None:
        if self._started:
            return
        self._started = True
        self._emit("message_start", {"type": "message_start", "message": {
            "id": self._message_id or new_id("msg"), "type": "message", "role": "assistant",
            "model": model or self.model, "content": [], "stop_reason": None, "stop_sequence": None,
            "usage": {"input_tokens": as_int(self._usage.get("prompt_tokens")), "output_tokens": 0}}})

    def _thinking_delta(self, thinking: str) -> None:
        if self._open_kind != "thinking":
            self._close_block()
            self._open_index = self._next_index
            self._next_index += 1
            self._open_kind = "thinking"
            self._emit("content_block_start", {"type": "content_block_start", "index": self._open_index,
                                               "content_block": {"type": "thinking", "thinking": ""}})
        self._emit("content_block_delta", {"type": "content_block_delta", "index": self._open_index,
                                           "delta": {"type": "thinking_delta", "thinking": thinking}})

    def _text_delta(self, text: str) -> None:
        if self._open_kind != "text":
            self._close_block()
            self._open_index = self._next_index
            self._next_index += 1
            self._open_kind = "text"
            self._emit("content_block_start", {"type": "content_block_start", "index": self._open_index,
                                               "content_block": {"type": "text", "text": ""}})
        self._emit("content_block_delta", {"type": "content_block_delta", "index": self._open_index,
                                           "delta": {"type": "text_delta", "text": text}})

    def _tool_delta(self, call: dict) -> None:
        key = as_int(call.get("index"))
        function = call.get("function") if isinstance(call.get("function"), dict) else {}
        if key not in self._tool_blocks:
            self._close_block()
            index = self._next_index
            self._next_index += 1
            self._tool_blocks[key] = index
            self._open_index = index
            self._open_kind = "tool"
            self._emit("content_block_start", {"type": "content_block_start", "index": index, "content_block": {
                "type": "tool_use", "id": call.get("id") or new_id("toolu"),
                "name": function.get("name") or "", "input": {}}})
        arguments = function.get("arguments")
        if arguments:
            self._emit("content_block_delta", {"type": "content_block_delta", "index": self._tool_blocks[key],
                                               "delta": {"type": "input_json_delta", "partial_json": arguments}})

    def _close_block(self) -> None:
        if self._open_index is None:
            return
        self._emit("content_block_stop", {"type": "content_block_stop", "index": self._open_index})
        self._open_index = None
        self._open_kind = None

    def _finish(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        self._close_block()
        stop_reason = "tool_use" if self._tool_blocks else _STOP_REASONS.get(self._finish_reason, "end_turn")
        self._emit("message_delta", {"type": "message_delta",
                                     "delta": {"stop_reason": stop_reason, "stop_sequence": None},
                                     "usage": {"output_tokens": as_int(self._usage.get("completion_tokens"))}})
        self._emit("message_stop", {"type": "message_stop"})

    def _emit(self, name: str, payload: dict) -> None:
        self._out.append(format_event(name, payload))
