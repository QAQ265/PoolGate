"""上游客户端与探测（只用标准库 http.client，不引入新依赖）。

连接按 (scheme, host, port) 复用：探测与对话都从池里取连接，用完能复用就放回去。
"""
from __future__ import annotations

import http.client
import json
import os
import select
import ssl
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Iterator

from .config import Upstream


class UpstreamError(Exception):
    """连不上上游，或上游的探测接口没给出可用结果。"""


@dataclass
class AccountQuota:
    """一个上游账号的额度。额度池按账号维度展示，标明来自哪家上游。"""

    account_id: str
    label: str
    credits: float | None
    usable: bool = False
    state: str = ""


@dataclass
class QuotaInfo:
    remaining: float | None
    accounts_total: int
    accounts_usable: int
    detail: dict = field(default_factory=dict)
    accounts: list[AccountQuota] = field(default_factory=list)


def number(value: object) -> float | None:
    """只认真正的数字（bool 不算），其余一律 None。"""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _parse(base_url: str) -> tuple[str, str, int, str]:
    parts = urllib.parse.urlsplit(base_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise UpstreamError(f"上游地址不合法：{base_url}")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return parts.scheme, parts.hostname, port, parts.path.rstrip("/")


def _key_of(conn: http.client.HTTPConnection) -> tuple[str, str, int]:
    scheme = "https" if isinstance(conn, http.client.HTTPSConnection) else "http"
    return scheme, conn.host, conn.port or (443 if scheme == "https" else 80)


def _alive(conn: http.client.HTTPConnection) -> bool:
    """空闲连接上不该有数据可读：能读说明对端已关或残留了数据，这条连接不能复用。"""
    sock = conn.sock
    if sock is None:
        return False
    try:
        pending = getattr(sock, "pending", None)
        if callable(pending) and pending():
            return False
        readable, _, _ = select.select([sock], [], [], 0)
    except (OSError, ValueError):
        return False
    return not readable


class ConnectionPool:
    """空闲连接池。

    只对 GET 自动重试一次（探测请求重发没有副作用）；对话请求不重试，避免重复计费。
    """

    def __init__(self, max_idle: int = 8, idle_timeout: float = 30.0):
        self.max_idle = max_idle
        self.idle_timeout = idle_timeout
        self._idle: dict[tuple[str, str, int], list[tuple[float, http.client.HTTPConnection]]] = {}
        self._lock = threading.Lock()
        self.stats = {"created": 0, "reused": 0, "discarded": 0, "retried": 0}

    def acquire(self, base_url: str, timeout: float):
        """返回 (连接, 路径前缀, 是否复用的)。"""
        scheme, host, port, prefix = _parse(base_url)
        conn = self._take((scheme, host, port))
        if conn is not None:
            if _alive(conn):
                try:
                    conn.sock.settimeout(timeout)
                except OSError:
                    pass
                with self._lock:
                    self.stats["reused"] += 1
                return conn, prefix, True
            self._close(conn)
        if scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=timeout,
                                                context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        with self._lock:
            self.stats["created"] += 1
        return conn, prefix, False

    def release(self, conn: http.client.HTTPConnection) -> None:
        with self._lock:
            bucket = self._idle.setdefault(_key_of(conn), [])
            if len(bucket) >= self.max_idle:
                self.stats["discarded"] += 1
                conn.close()
                return
            bucket.append((time.monotonic(), conn))

    def _take(self, key) -> http.client.HTTPConnection | None:
        with self._lock:
            bucket = self._idle.get(key)
            if not bucket:
                return None
            now = time.monotonic()
            while bucket:
                stamp, conn = bucket.pop()
                if now - stamp <= self.idle_timeout:
                    return conn
                self.stats["discarded"] += 1
                conn.close()
            return None

    def _close(self, conn: http.client.HTTPConnection) -> None:
        with self._lock:
            self.stats["discarded"] += 1
        conn.close()

    def idle_count(self) -> int:
        with self._lock:
            return sum(len(bucket) for bucket in self._idle.values())


DEFAULT_POOL = ConnectionPool()

# ── WorkBuddy 串行节流 ───────────────────────────────────────────────
# WorkBuddy 的登录会话对短时间内的连续/并发对话请求很敏感：实测同一 token
# 连续两次对话（间隔 <1s）后，上游会把整条会话吊销（401 → 刷新时 12153
# refresh token revoked），只能重新扫码。这里对 workbuddy 上游的对话请求
# 做「单飞 + 最小间隔」：上一轮响应结束并等待 gap 秒后，才发下一轮。
# 间隔可用 POOLGATE_WORKBUDDY_MIN_GAP 调整（秒，0=关闭）。
_PACE_GUARD = threading.Lock()
_PACE_LOCKS: dict[str, threading.Lock] = {}
_PACE_LAST: dict[str, float] = {}
_PACE_DEFAULT_GAP = 2.0


def _pace_gap(up: Upstream, method: str, path: str) -> float:
    if up.name != "workbuddy" or method.upper() != "POST":
        return 0.0
    if "/chat/completions" not in path and "/messages" not in path:
        return 0.0
    raw = os.environ.get("POOLGATE_WORKBUDDY_MIN_GAP")
    if raw is None or not str(raw).strip():
        return _PACE_DEFAULT_GAP
    try:
        return max(0.0, float(raw))
    except (TypeError, ValueError):
        return _PACE_DEFAULT_GAP


def _pace_lock(name: str) -> threading.Lock:
    with _PACE_GUARD:
        lock = _PACE_LOCKS.get(name)
        if lock is None:
            lock = _PACE_LOCKS[name] = threading.Lock()
        return lock


def _pace_acquire(up: Upstream, gap: float) -> threading.Lock:
    lock = _pace_lock(up.name)
    lock.acquire()
    try:
        wait = gap - (time.monotonic() - _PACE_LAST.get(up.name, 0.0))
        if wait > 0:
            time.sleep(wait)
    except BaseException:
        lock.release()
        raise
    return lock


def _pace_release(up: Upstream, gap: float, lock: threading.Lock) -> None:
    try:
        _PACE_LAST[up.name] = time.monotonic() if gap > 0 else 0.0
    finally:
        try:
            lock.release()
        except RuntimeError:
            pass


def _release_response_pace(response) -> None:
    fn = getattr(response, "_poolgate_pace_release", None)
    if callable(fn):
        try:
            response._poolgate_pace_release = None
        except Exception:
            pass
        try:
            fn()
        except Exception:
            pass


def send(up: Upstream, method: str, path: str, *, body: bytes | None = None,
         headers: dict[str, str] | None = None, timeout: float | None = None,
         pool: ConnectionPool | None = None):
    """发出请求，返回 (status, headers, response, conn)。

    调用方读完 response 后负责收尾：非流式用 read_all，流式用 iter_body（它们负责归还连接）。
    """
    pool = pool or DEFAULT_POOL
    merged = {}
    if up.api_key:
        merged["Authorization"] = f"Bearer {up.api_key}"
    merged.update(headers or {})
    gap = _pace_gap(up, method, path)
    pace_lock = _pace_acquire(up, gap) if gap > 0 else None
    attempt = 0
    try:
        while True:
            conn, prefix, reused = pool.acquire(up.base_url, timeout or up.timeout)
            try:
                conn.request(method, prefix + path, body=body, headers=merged)
                response = conn.getresponse()
            except Exception as exc:  # 连接被拒 / 超时 / DNS 都归为「连不上」
                conn.close()
                if reused and method == "GET" and attempt == 0:
                    attempt += 1  # 空闲连接被对端悄悄关掉了：换条新的重发一次
                    with pool._lock:
                        pool.stats["retried"] += 1
                    continue
                raise UpstreamError(f"{up.name} {method} {path} 连不上：{exc}") from exc
            if pace_lock is not None:
                lock, release_gap = pace_lock, gap
                pace_lock = None

                def _release(u=up, g=release_gap, l=lock):
                    _pace_release(u, g, l)

                response._poolgate_pace_release = _release
            return response.status, response.headers, response, conn
    except BaseException:
        if pace_lock is not None:
            _pace_release(up, gap, pace_lock)
        raise


def _recycle(conn, response, pool: ConnectionPool) -> None:
    """响应读完后的收尾：能复用就放回池子，否则关掉。"""
    if response.will_close or conn.sock is None or not response.isclosed():
        conn.close()
    else:
        pool.release(conn)


def read_all(response, conn, pool: ConnectionPool | None = None) -> bytes:
    try:
        return response.read()
    finally:
        _release_response_pace(response)
        _recycle(conn, response, pool or DEFAULT_POOL)


def iter_body(response, conn, chunk: int = 65536,
              pool: ConnectionPool | None = None) -> Iterator[bytes]:
    """边读边吐。用 read1 而不是 read：有多少返回多少，不会为了凑满 chunk 卡住 SSE。"""
    finished = False
    try:
        while True:
            data = response.read1(chunk)
            if not data:
                finished = True
                return
            yield data
    finally:
        _release_response_pace(response)
        if finished:
            _recycle(conn, response, pool or DEFAULT_POOL)
        else:
            conn.close()  # 客户端中途断开：连接状态不明，直接关


def read_json(up: Upstream, method: str, path: str) -> object:
    status, _, response, conn = send(up, method, path, timeout=up.probe_timeout)
    raw = read_all(response, conn)
    if status >= 400:
        raise UpstreamError(f"{up.name} {path} 返回 {status}")
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except json.JSONDecodeError as exc:
        raise UpstreamError(f"{up.name} {path} 返回的不是 JSON") from exc


def probe_health(up: Upstream) -> tuple[bool, str]:
    try:
        status, _, response, conn = send(up, "GET", up.health_path, timeout=up.probe_timeout)
        read_all(response, conn)
    except UpstreamError as exc:
        return False, str(exc)
    return status < 400, f"{up.health_path} 返回 {status}"


def fetch_models(up: Upstream) -> tuple[dict, ...]:
    data = read_json(up, "GET", up.models_path)
    rows = data.get("data") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise UpstreamError(f"{up.name} {up.models_path} 没有 data 数组")
    return tuple(row for row in rows if isinstance(row, dict) and isinstance(row.get("id"), str))


def fetch_quota(up: Upstream) -> QuotaInfo:
    if up.quota_kind == "trae":
        return _quota_trae(up)
    if up.quota_kind == "workbuddy":
        return _quota_workbuddy(up)
    raise UpstreamError(f"{up.name} 未配置额度探测")


def _quota_trae(up: Upstream) -> QuotaInfo:
    """trae2api-hub：GET /credits/summary（只读本地快照，不触发上游查询）。"""
    data = read_json(up, "GET", "/credits/summary")
    rows = [r for r in (data.get("accounts") or []) if isinstance(r, dict)]
    totals = data.get("totals") if isinstance(data.get("totals"), dict) else {}
    remaining = number(totals.get("remain"))
    if remaining is None:
        values = [number(r.get("credits_remain_effective")) for r in rows]
        known = [v for v in values if v is not None]
        remaining = sum(known) if known else None
    usable = sum(1 for r in rows if (number(r.get("credits_remain_effective")) or 0) > 0)
    accounts = []
    for r in rows:
        aid = str(r.get("uid") or "")
        credits = number(r.get("credits_remain_effective"))
        if credits is None:
            credits = number(r.get("credits_remain"))
        accounts.append(AccountQuota(
            account_id=aid,
            label=str(r.get("nickname") or aid),
            credits=credits,
            usable=bool(credits is not None and credits > 0),
        ))
    return QuotaInfo(remaining=remaining, accounts_total=len(rows), accounts_usable=usable,
                     detail={"by_realm": data.get("by_realm") or {}}, accounts=accounts)


def _quota_workbuddy(up: Upstream) -> QuotaInfo:
    """workbuddy2api：GET /status（账号池运行时状态，credits 是可花费积分余额）。"""
    data = read_json(up, "GET", "/status")
    rows = [r for r in (data.get("accounts") or []) if isinstance(r, dict)]
    total, known, usable = 0.0, False, 0
    accounts = []
    for row in rows:
        credits = number(row.get("credits"))
        aid = str(row.get("uid") or "")
        blocked = row.get("cooling") or row.get("disabled") or row.get("manual_disabled")
        states = []
        if row.get("cooling"):
            states.append("冷却")
        if row.get("disabled"):
            states.append("停用")
        if row.get("manual_disabled"):
            states.append("手动停用")
        if row.get("consecutive_fails"):
            states.append("连续失败 %s" % row.get("consecutive_fails"))
        if credits is not None:
            known = True
            total += credits
            if credits > 0 and not blocked:
                usable += 1
        accounts.append(AccountQuota(
            account_id=aid,
            label=str(row.get("nickname") or aid),
            credits=credits,
            usable=bool(credits is not None and credits > 0 and not blocked),
            state="、".join(states),
        ))
    return QuotaInfo(remaining=round(total, 6) if known else None,
                     accounts_total=len(rows), accounts_usable=usable, accounts=accounts)
