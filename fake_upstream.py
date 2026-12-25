"""自测用的假上游：模拟三种上游形态的对外接口。

  kind="trae"       —— trae2api-hub：OpenAI + Anthropic 双口径，带 /credits/summary
  kind="workbuddy"  —— workbuddy2api：只有 OpenAI 口径，带 /status
  kind="anthropic"  —— 只说 Anthropic 的上游（用来验证 OpenAI 客户端 → Anthropic 上游的转换）

另有两个不鉴权的辅助端点：
  POST /__ctl   改状态：{"credits": x, "fail": bool, "mode": "text"|"tool", "models": [...]}
  GET  /__last  取上一次收到的请求体（断言协议转换是否正确）
"""
from __future__ import annotations

import json
import sys
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class QuietServer(ThreadingHTTPServer):
    """客户端断开（连接池被回收/进程退出）不算错误，不打印堆栈。"""

    daemon_threads = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, TimeoutError)):
            return
        super().handle_error(request, client_address)

TOOL_CALL = {"name": "get_weather", "arguments": {"city": "Shanghai"}}


@dataclass
class FakeState:
    name: str
    kind: str  # trae | workbuddy | anthropic
    api_key: str
    credits: float
    models: list[str]
    fail: bool = False
    mode: str = "text"  # text | tool
    delay: float = 0.0  # 响应前的人为延迟，用来测并发与排队
    requests: int = 0
    last_request: dict | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "FakeUpstream/0.1"

    def log_message(self, fmt, *args):  # 自测输出保持干净
        pass

    @property
    def state(self) -> FakeState:
        return self.server.state

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: object) -> None:
        self._send(status, json.dumps(payload).encode("utf-8"), "application/json")

    def _not_found(self, path: str) -> None:
        self._json(404, {"error": {"message": f"not found: {path}", "type": "invalid_request_error"}})

    def _authorized(self) -> bool:
        token = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
        if token == self.state.api_key:
            return True
        self._json(401, {"error": {"message": "invalid api key", "type": "authentication_error"}})
        return False

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        st = self.state
        if path == "/__last":
            with st.lock:
                self._json(200, {"last_request": st.last_request})
            return
        if path in ("/ping", "/healthz", "/livez"):
            if st.kind == "trae":
                self._send(200, b"pong\n", "text/plain; charset=utf-8")
            else:
                self._json(200, {"ok": True})
            return
        if path == "/credits/summary" and st.kind == "trae":
            if not self._authorized():
                return
            with st.lock:
                credits = st.credits
            half = credits / 2
            self._json(200, {
                "by_realm": {"cn": credits},
                "totals": {"remain": credits, "accounts": 2},
                "accounts": [
                    {"uid": "trae-1", "realm": "cn", "credits_remain": half, "credits_remain_effective": half},
                    {"uid": "trae-2", "realm": "cn", "credits_remain": half, "credits_remain_effective": half},
                ],
            })
            return
        if path == "/status" and st.kind == "workbuddy":
            if not self._authorized():
                return
            with st.lock:
                credits = st.credits
            self._json(200, {"accounts": [
                {"uid": "wb-1", "credits": credits, "cooling": False, "disabled": False, "manual_disabled": False},
                {"uid": "wb-2", "credits": 0, "cooling": True, "disabled": False, "manual_disabled": False},
            ]})
            return
        if path == "/v1/models":
            if not self._authorized():
                return
            with st.lock:
                models = list(st.models)
            self._json(200, {"object": "list",
                             "data": [{"id": m, "object": "model", "owned_by": st.name,
                                       "consumption_rate": 0.12, "context_window": 256000}
                                      for m in models]})
            return
        self._not_found(path)

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        st = self.state
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"

        if path == "/__ctl":
            patch = json.loads(raw or b"{}")
            with st.lock:
                if "credits" in patch:
                    st.credits = float(patch["credits"])
                if "fail" in patch:
                    st.fail = bool(patch["fail"])
                if "mode" in patch:
                    st.mode = str(patch["mode"])
                if "delay" in patch:
                    st.delay = float(patch["delay"])
                if "models" in patch:
                    st.models = list(patch["models"])
            self._json(200, {"ok": True})
            return
        if path not in ("/v1/chat/completions", "/v1/messages"):
            self._not_found(path)
            return
        if path == "/v1/messages" and st.kind == "workbuddy":
            self._not_found(path)  # workbuddy2api 只有 OpenAI 口径
            return
        if path == "/v1/chat/completions" and st.kind == "anthropic":
            self._not_found(path)  # 这个上游只说 Anthropic
            return
        if not self._authorized():
            return

        payload = json.loads(raw or b"{}")
        with st.lock:
            st.requests += 1
            st.last_request = payload
            fail, mode, delay = st.fail, st.mode, st.delay
        if delay > 0:
            time.sleep(delay)
        if fail:
            self._json(503, {"error": {"message": "no healthy account", "type": "api_error"}})
            return
        model = payload.get("model") or ""
        stream = bool(payload.get("stream"))
        if path == "/v1/messages":
            self._anthropic(stream, model, mode)
        else:
            self._openai(stream, model, mode)

    def _openai(self, stream: bool, model: str, mode: str) -> None:
        st = self.state
        usage = {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        if st.kind == "workbuddy":
            usage["credit"] = 0.5  # workbuddy 上游自己带 credit，trae 不带（走网关的 rates 估算）
        tool = mode == "tool"
        thinking = mode == "thinking"
        base = {"id": "chatcmpl-fake", "model": model, "upstream": st.name}
        if stream:
            if tool:
                chunks = [
                    {**base, "object": "chat.completion.chunk",
                     "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""},
                                  "finish_reason": None}]},
                    {**base, "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"tool_calls": [
                        {"index": 0, "id": "call_fake", "type": "function",
                         "function": {"name": TOOL_CALL["name"], "arguments": ""}}]}, "finish_reason": None}]},
                    {**base, "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"tool_calls": [
                        {"index": 0, "function": {"arguments": '{"city":'}}]}, "finish_reason": None}]},
                    {**base, "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"tool_calls": [
                        {"index": 0, "function": {"arguments": '"Shanghai"}'}}]}, "finish_reason": None}]},
                    {**base, "object": "chat.completion.chunk",
                     "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}], "usage": usage},
                ]
            elif thinking:
                chunks = [
                    {**base, "object": "chat.completion.chunk",
                     "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""},
                                  "finish_reason": None}]},
                    {**base, "object": "chat.completion.chunk",
                     "choices": [{"index": 0, "delta": {"reasoning_content": "think-"},
                                  "finish_reason": None}]},
                    {**base, "object": "chat.completion.chunk",
                     "choices": [{"index": 0, "delta": {"reasoning_content": "step"},
                                  "finish_reason": None}]},
                    {**base, "object": "chat.completion.chunk",
                     "choices": [{"index": 0, "delta": {"content": f"hi from {st.name}"},
                                  "finish_reason": None}]},
                    {**base, "object": "chat.completion.chunk",
                     "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": usage},
                ]
            else:
                chunks = [
                    {**base, "object": "chat.completion.chunk",
                     "choices": [{"index": 0, "delta": {"role": "assistant", "content": f"hi from {st.name}"},
                                  "finish_reason": None}]},
                    {**base, "object": "chat.completion.chunk",
                     "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": usage},
                ]
            self._sse([*chunks, "[DONE]"])
            return
        message = {"role": "assistant", "content": None if tool else f"hi from {st.name}"}
        if tool:
            message["tool_calls"] = [{"id": "call_fake", "type": "function", "function": {
                "name": TOOL_CALL["name"], "arguments": json.dumps(TOOL_CALL["arguments"])}}]
        if thinking:
            message["reasoning_content"] = "think-step"
        self._json(200, {**base, "object": "chat.completion",
                         "choices": [{"index": 0, "message": message,
                                      "finish_reason": "tool_calls" if tool else "stop"}],
                         "usage": usage})

    def _anthropic(self, stream: bool, model: str, mode: str) -> None:
        st = self.state
        tool = mode == "tool"
        thinking = mode == "thinking"
        if stream:
            events: list = [("message_start", {"type": "message_start", "message": {
                "id": "msg_fake", "role": "assistant", "model": model,
                "usage": {"input_tokens": 8, "output_tokens": 0}}})]
            if tool:
                events += [
                    ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {
                        "type": "tool_use", "id": "toolu_fake", "name": TOOL_CALL["name"], "input": {}}}),
                    ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                             "delta": {"type": "input_json_delta", "partial_json": '{"city":'}}),
                    ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                             "delta": {"type": "input_json_delta", "partial_json": '"Shanghai"}'}}),
                    ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                    ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "tool_use"},
                                       "usage": {"output_tokens": 4}}),
                ]
            elif thinking:
                events += [
                    ("content_block_start", {"type": "content_block_start", "index": 0,
                                             "content_block": {"type": "thinking", "thinking": ""}}),
                    ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                             "delta": {"type": "thinking_delta", "thinking": "think-step"}}),
                    ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                    ("content_block_start", {"type": "content_block_start", "index": 1,
                                             "content_block": {"type": "text", "text": ""}}),
                    ("content_block_delta", {"type": "content_block_delta", "index": 1,
                                             "delta": {"type": "text_delta", "text": f"hi from {st.name}"}}),
                    ("content_block_stop", {"type": "content_block_stop", "index": 1}),
                    ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                                       "usage": {"output_tokens": 4}}),
                ]
            else:
                events += [
                    ("content_block_start", {"type": "content_block_start", "index": 0,
                                             "content_block": {"type": "text", "text": ""}}),
                    ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                             "delta": {"type": "text_delta", "text": f"hi from {st.name}"}}),
                    ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                    ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                                       "usage": {"output_tokens": 4}}),
                ]
            self._sse([*events, ("message_stop", {"type": "message_stop"})])
            return
        if tool:
            content = [{"type": "tool_use", "id": "toolu_fake", "name": TOOL_CALL["name"],
                        "input": TOOL_CALL["arguments"]}]
        elif thinking:
            content = [{"type": "thinking", "thinking": "think-step", "signature": "sig"},
                       {"type": "text", "text": f"hi from {st.name}"}]
        else:
            content = [{"type": "text", "text": f"hi from {st.name}"}]
        self._json(200, {"id": "msg_fake", "type": "message", "role": "assistant", "model": model,
                         "upstream": st.name, "content": content,
                         "stop_reason": "tool_use" if tool else "end_turn",
                         "usage": {"input_tokens": 8, "output_tokens": 4}})

    def _sse(self, events: list) -> None:
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        for event in events:
            if isinstance(event, tuple):
                name, payload = event
                self.wfile.write(f"event: {name}\n".encode("utf-8"))
                data = json.dumps(payload)
            else:
                data = event if isinstance(event, str) else json.dumps(event)
            self.wfile.write(b"data: " + data.encode("utf-8") + b"\n\n")
            self.wfile.flush()


def start_fake(name: str, kind: str, api_key: str, *, credits: float, models: list[str],
               port: int = 0) -> ThreadingHTTPServer:
    server = QuietServer(("127.0.0.1", port), Handler)
    server.state = FakeState(name=name, kind=kind, api_key=api_key, credits=credits, models=list(models))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
