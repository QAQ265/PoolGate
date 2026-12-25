"""SSE 的最小读写工具：解析上游事件流、拼出要发给客户端的事件。"""
from __future__ import annotations

import json
from typing import Iterator


def format_event(name: str | None, payload: object) -> bytes:
    data = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
    head = f"event: {name}\n" if name else ""
    return f"{head}data: {data}\n\n".encode("utf-8")


class SseReader:
    """把任意切分的字节流还原成 (event 名, data 串) —— 事件可能跨 chunk 边界。"""

    MAX_BUFFER = 1 << 20

    def __init__(self) -> None:
        self._buffer = b""
        self._event: str | None = None
        self._data: list[str] = []

    def feed(self, chunk: bytes) -> Iterator[tuple[str | None, str]]:
        self._buffer += chunk
        while b"\n" in self._buffer:
            line, self._buffer = self._buffer.split(b"\n", 1)
            yield from self._line(line.decode("utf-8", "replace").rstrip("\r"))
        if len(self._buffer) > self.MAX_BUFFER:  # 不是 SSE 的二进制流：丢掉，别把内存吃满
            self._buffer = b""

    def flush(self) -> Iterator[tuple[str | None, str]]:
        """流结束时，把最后一个没被空行收尾的事件也吐出来。"""
        if self._data:
            data = "\n".join(self._data)
            event, self._event, self._data = self._event, None, []
            yield event, data

    def _line(self, line: str) -> Iterator[tuple[str | None, str]]:
        if not line:
            if self._data:
                data = "\n".join(self._data)
                event, self._event, self._data = self._event, None, []
                yield event, data
            return
        if line.startswith(":"):
            return
        name, _, value = line.partition(":")
        if value.startswith(" "):
            value = value[1:]
        if name == "event":
            self._event = value
        elif name == "data":
            self._data.append(value)
