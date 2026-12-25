"""客户端说 OpenAI、上游说 Anthropic 时的转换。

请求：OpenAI Chat Completions → Anthropic Messages
响应：Anthropic Messages → OpenAI Chat Completions（非流式与增量块）
"""
from __future__ import annotations

import json
import time

from ..sse import SseReader, format_event
from .common import (as_int, error_message, flatten_text, loads_arguments, new_id, openai_error_body)

_STOP_REASONS = {"end_turn": "stop", "max_tokens": "length", "tool_use": "tool_calls",
                 "stop_sequence": "stop", "refusal": "content_filter"}
# Anthropic 的 max_tokens 是必填项，OpenAI 客户端常常不传
DEFAULT_MAX_TOKENS = 4096


def openai_request_to_anthropic(payload: dict) -> dict:
    system_parts: list[str] = []
    messages: list[dict] = []
    for message in payload.get("messages") or []:
        if not isinstance(message, dict):
            continue
        role = message.get("role")
        content = message.get("content")
        if role in ("system", "developer"):
            text = flatten_text(content)
            if text:
                system_parts.append(text)
        elif role == "tool":
            _append(messages, "user", {"type": "tool_result", "tool_use_id": message.get("tool_call_id") or "",
                                       "content": flatten_text(content)})
        elif role == "assistant":
            reasoning = message.get("reasoning_content")
            if not isinstance(reasoning, str):
                reasoning = message.get("reasoning")
            if isinstance(reasoning, str) and reasoning:
                _append(messages, "assistant", {"type": "thinking", "thinking": reasoning, "signature": ""})
            text = flatten_text(content)
            if text:
                _append(messages, "assistant", {"type": "text", "text": text})
            for call in message.get("tool_calls") or []:
                if not isinstance(call, dict):
                    continue
                function = call.get("function") if isinstance(call.get("function"), dict) else {}
                _append(messages, "assistant", {
                    "type": "tool_use", "id": call.get("id") or new_id("toolu"),
                    "name": function.get("name") or "", "input": loads_arguments(function.get("arguments"))})
        else:
            for block in _content_blocks(content):
                _append(messages, "user", block)

    instruction = _response_format_instruction(payload.get("response_format"))
    if instruction:
        system_parts.append(instruction)  # Anthropic 没有 response_format，用系统指令约束输出
    out: dict = {
        "model": payload.get("model"),
        "max_tokens": as_int(payload.get("max_tokens") or payload.get("max_completion_tokens"),
                             DEFAULT_MAX_TOKENS) or DEFAULT_MAX_TOKENS,
        "messages": messages,
    }
    if system_parts:
        out["system"] = "\n\n".join(system_parts)
    for name in ("temperature", "top_p", "top_k"):
        if payload.get(name) is not None:
            out[name] = payload[name]
    stop = payload.get("stop")
    if isinstance(stop, str) and stop:
        out["stop_sequences"] = [stop]
    elif isinstance(stop, list) and stop:
        out["stop_sequences"] = [s for s in stop if isinstance(s, str)]
    if payload.get("stream"):
        out["stream"] = True
    tools = _tools(payload.get("tools"))
    if tools:
        out["tools"] = tools
    _apply_tool_choice(payload.get("tool_choice"), payload.get("parallel_tool_calls"), out)
    if payload.get("user"):
        out["metadata"] = {"user_id": payload["user"]}
    return out


def _append(messages: list[dict], role: str, block: dict) -> None:
    """连续同角色消息合并成一条（Anthropic 要求 user / assistant 交替）。"""
    if messages and messages[-1]["role"] == role:
        messages[-1]["content"].append(block)
    else:
        messages.append({"role": role, "content": [block]})


def _response_format_instruction(fmt: object) -> str:
    """把 OpenAI 的 response_format 翻成一句系统指令。"""
    if not isinstance(fmt, dict):
        return ""
    kind = fmt.get("type")
    if kind == "json_object":
        return "Respond with a single valid JSON object and nothing else."
    if kind == "json_schema":
        spec = fmt.get("json_schema") if isinstance(fmt.get("json_schema"), dict) else {}
        schema = spec.get("schema") if isinstance(spec.get("schema"), dict) else {}
        if schema:
            return ("Respond with a single valid JSON value matching this JSON schema and nothing else:\n"
                    + json.dumps(schema, ensure_ascii=False))
        return "Respond with a single valid JSON value and nothing else."
    return ""


def _content_blocks(content: object) -> list[dict]:
    if isinstance(content, str):
        return [{"type": "text", "text": content}] if content else []
    blocks = []
    for part in content or []:
        if not isinstance(part, dict):
            continue
        kind = part.get("type")
        if kind in ("text", "input_text", "output_text"):
            if part.get("text"):
                blocks.append({"type": "text", "text": part["text"]})
        elif kind == "image_url":
            image = part.get("image_url") if isinstance(part.get("image_url"), dict) else {}
            source = _image_source(image.get("url") or "")
            if source:
                blocks.append({"type": "image", "source": source})
    return blocks


def _image_source(url: str) -> dict | None:
    if not url:
        return None
    if url.startswith("data:") and ";base64," in url:
        head, _, data = url.partition(";base64,")
        return {"type": "base64", "media_type": head[5:] or "image/png", "data": data}
    return {"type": "url", "url": url}


def _tools(tools: object) -> list[dict]:
    out = []
    for tool in tools or []:
        if not isinstance(tool, dict):
            continue
        function = tool.get("function") if isinstance(tool.get("function"), dict) else tool
        if not function.get("name"):
            continue
        out.append({"name": function["name"], "description": function.get("description") or "",
                    "input_schema": function.get("parameters") or {"type": "object", "properties": {}}})
    return out


def _apply_tool_choice(choice: object, parallel: object, out: dict) -> None:
    if choice == "auto":
        out["tool_choice"] = {"type": "auto"}
    elif choice == "required":
        out["tool_choice"] = {"type": "any"}
    elif choice == "none":
        out["tool_choice"] = {"type": "none"}
    elif isinstance(choice, dict):
        function = choice.get("function") if isinstance(choice.get("function"), dict) else {}
        if function.get("name"):
            out["tool_choice"] = {"type": "tool", "name": function["name"]}
    if parallel is False and out.get("tool_choice"):
        out["tool_choice"]["disable_parallel_tool_use"] = True


def anthropic_response_to_openai(payload: dict, model: str = "") -> dict:
    texts, thinking, tool_calls = [], [], []
    for block in payload.get("content") or []:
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
            tool_calls.append({"id": block.get("id") or new_id("call"), "type": "function",
                               "function": {"name": block.get("name") or "",
                                            "arguments": json.dumps(block.get("input") or {}, ensure_ascii=False)}})
    usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
    prompt = as_int(usage.get("input_tokens"))
    completion = as_int(usage.get("output_tokens"))
    message = {"role": "assistant",
               "content": "\n".join(texts) if texts else (None if tool_calls else "")}
    if thinking:
        message["reasoning_content"] = "\n".join(thinking)
    if tool_calls:
        message["tool_calls"] = tool_calls
    return {
        "id": _completion_id(payload.get("id")),
        "object": "chat.completion",
        "created": int(time.time()),
        "model": payload.get("model") or model,
        "choices": [{"index": 0, "message": message,
                     "finish_reason": "tool_calls" if tool_calls
                     else _STOP_REASONS.get(payload.get("stop_reason"), "stop")}],
        "usage": {"prompt_tokens": prompt, "completion_tokens": completion,
                  "total_tokens": prompt + completion},
    }


def anthropic_error_to_openai(status: int, payload: object, fallback: str = "") -> dict:
    return openai_error_body(status, error_message(payload, fallback))


def _completion_id(raw: object) -> str:
    text = str(raw or "")
    if text.startswith("msg_"):
        return "chatcmpl-" + text[4:]
    return f"chatcmpl-{text}" if text else new_id("chatcmpl")


class AnthropicToOpenAIStream:
    """把 Anthropic 的事件流翻成 OpenAI 的增量块，最后补一个 [DONE]。"""

    def __init__(self, model: str):
        self.model = model
        self._reader = SseReader()
        self._out: list[bytes] = []
        self._started = False
        self._finished = False
        self._id = ""
        self._created = int(time.time())
        self._upstream_model = ""
        self._tool_index: dict[int, int] = {}  # Anthropic 内容块下标 → OpenAI tool_calls 下标
        self._thinking_blocks: set[int] = set()
        self._next_tool = 0
        self._stop_reason: str | None = None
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
        self._finish()
        return b"".join(self._out)

    def _data(self, data: str) -> None:
        try:
            payload = json.loads(data)
        except json.JSONDecodeError:
            return
        if not isinstance(payload, dict):
            return
        kind = payload.get("type")
        if kind == "message_start":
            message = payload.get("message") if isinstance(payload.get("message"), dict) else {}
            self._id = _completion_id(message.get("id"))
            self._upstream_model = message.get("model") or ""
            self._merge_usage(message.get("usage"))
            self._first_chunk()
        elif kind == "content_block_start":
            block = payload.get("content_block") if isinstance(payload.get("content_block"), dict) else {}
            if block.get("type") == "thinking":
                self._thinking_blocks.add(as_int(payload.get("index")))
                self._first_chunk()
            elif block.get("type") == "tool_use":
                index = as_int(payload.get("index"))
                tool_index = self._next_tool
                self._next_tool += 1
                self._tool_index[index] = tool_index
                self._chunk({"tool_calls": [{"index": tool_index, "id": block.get("id") or new_id("call"),
                                             "type": "function",
                                             "function": {"name": block.get("name") or "", "arguments": ""}}]})
        elif kind == "content_block_delta":
            delta = payload.get("delta") if isinstance(payload.get("delta"), dict) else {}
            if delta.get("type") == "text_delta" and delta.get("text"):
                self._first_chunk()
                self._chunk({"content": delta["text"]})
            elif delta.get("type") == "thinking_delta" and delta.get("thinking"):
                if as_int(payload.get("index")) in self._thinking_blocks:
                    self._first_chunk()
                    self._chunk({"reasoning_content": delta["thinking"]})
            elif delta.get("type") == "input_json_delta" and delta.get("partial_json"):
                index = as_int(payload.get("index"))
                if index in self._tool_index:
                    self._chunk({"tool_calls": [{"index": self._tool_index[index],
                                                 "function": {"arguments": delta["partial_json"]}}]})
        elif kind == "message_delta":
            delta = payload.get("delta") if isinstance(payload.get("delta"), dict) else {}
            self._stop_reason = delta.get("stop_reason") or self._stop_reason
            self._merge_usage(payload.get("usage"))
        elif kind == "message_stop":
            self._finish()
        elif kind == "error":
            error = payload.get("error") if isinstance(payload.get("error"), dict) else {}
            self._out.append(format_event(None, {"error": {
                "message": error.get("message") or "upstream error",
                "type": error.get("type") or "api_error"}}))
            self._finished = True
            self._out.append(format_event(None, "[DONE]"))

    def _merge_usage(self, usage: object) -> None:
        if isinstance(usage, dict):
            self._usage.update({k: v for k, v in usage.items()
                                if isinstance(v, (int, float)) and not isinstance(v, bool)})

    def _first_chunk(self) -> None:
        if self._started:
            return
        self._started = True
        self._chunk({"role": "assistant", "content": ""})

    def _chunk(self, delta: dict, finish_reason: str | None = None, usage: dict | None = None) -> None:
        payload = {"id": self._id or _completion_id(""), "object": "chat.completion.chunk",
                   "created": self._created, "model": self._upstream_model or self.model,
                   "choices": [{"index": 0, "delta": delta, "finish_reason": finish_reason}]}
        if usage:
            payload["usage"] = usage
        self._out.append(format_event(None, payload))

    def _finish(self) -> None:
        if self._finished:
            return
        self._finished = True
        self._first_chunk()
        prompt = as_int(self._usage.get("input_tokens"))
        completion = as_int(self._usage.get("output_tokens"))
        finish = "tool_calls" if self._tool_index else _STOP_REASONS.get(self._stop_reason, "stop")
        self._chunk({}, finish_reason=finish,
                    usage={"prompt_tokens": prompt, "completion_tokens": completion,
                           "total_tokens": prompt + completion})
        self._out.append(format_event(None, "[DONE]"))
