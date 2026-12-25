"""并发与速率限制：全局并发上限、每把 key 的并发与每分钟请求数。"""
from __future__ import annotations

import asyncio
import time
from collections import deque

from .config import ClientKey, Config


class SlotTimeout(Exception):
    """等不到并发名额。"""


class Lease:
    """一次请求占到的并发名额；release 可重复调用，只生效一次。"""

    def __init__(self, semaphores: list[asyncio.Semaphore]):
        self._semaphores = semaphores
        self._released = False

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        for semaphore in reversed(self._semaphores):
            semaphore.release()


class Limits:
    def __init__(self, config: Config):
        self.queue_timeout = config.queue_timeout
        self._global = asyncio.Semaphore(config.max_concurrency) if config.max_concurrency > 0 else None
        self._per_key: dict[str, asyncio.Semaphore] = {}
        self._windows: dict[str, deque[float]] = {}

    def check_rate(self, key: ClientKey) -> bool:
        """滑动窗口（60 秒）内是否还有配额；有就把这次请求记进去。"""
        limit = key.rate_limit_per_minute
        if not limit:
            return True
        now = time.monotonic()
        window = self._windows.setdefault(key.name, deque())
        while window and now - window[0] >= 60.0:
            window.popleft()
        if len(window) >= limit:
            return False
        window.append(now)
        return True

    async def acquire(self, key: ClientKey) -> Lease:
        """按顺序占全局与本 key 的名额；总共最多等 queue_timeout 秒。"""
        semaphores: list[asyncio.Semaphore] = []
        if self._global is not None:
            semaphores.append(self._global)
        per_key = self._key_semaphore(key)
        if per_key is not None:
            semaphores.append(per_key)
        if not semaphores:
            return Lease([])
        deadline = time.monotonic() + self.queue_timeout
        acquired: list[asyncio.Semaphore] = []
        for semaphore in semaphores:
            # 下限 50ms：wait_for 传 0 时连「立刻可拿」也会被判超时
            remaining = max(deadline - time.monotonic(), 0.05)
            try:
                await asyncio.wait_for(semaphore.acquire(), timeout=remaining)
            except asyncio.TimeoutError:
                for held in reversed(acquired):
                    held.release()
                raise SlotTimeout() from None
            acquired.append(semaphore)
        return Lease(acquired)

    def _key_semaphore(self, key: ClientKey) -> asyncio.Semaphore | None:
        if not key.max_concurrency:
            return None
        semaphore = self._per_key.get(key.name)
        if semaphore is None:
            semaphore = asyncio.Semaphore(key.max_concurrency)
            self._per_key[key.name] = semaphore
        return semaphore
