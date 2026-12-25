"""统一聚合网关的 HTTP 层。

对外：一个入口 + 一套 key —— OpenAI /v1/chat/completions、Anthropic /v1/messages（含 count_tokens）、
/v1/models、/v1/quota、/healthz。
对内：把请求转给额度池里选中的上游，用上游自己的 key 鉴权；客户端的 key 不离开本网关。
客户端协议与上游协议不一致时由 translate 做互转。
"""
from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Iterator

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse

from . import translate
from . import upstream as up_client
from . import wbguard
from . import wbsync
from .config import ClientKey, ConfigError, Upstream, load, parse, read_raw, write_raw
from .keys import generate_key, hash_key, hash_password
from .limits import Lease, SlotTimeout
from .pool import Pool, SOURCE_LABELS
from .sse import SseReader
from .upstream import UpstreamError

logger = logging.getLogger("poolgate")

# 只透传这些请求头：其余（Cookie、客户端自己的鉴权头等）不该跑到上游去。
FORWARD_HEADERS = ("content-type", "accept", "anthropic-version", "anthropic-beta", "openai-beta", "x-realm")
ANTHROPIC_VERSION = "2023-06-01"
TRUTHY = ("1", "true", "yes")
MAX_N = 8
WEB_DIR = Path(__file__).resolve().parent / "web"
WEB_INDEX = WEB_DIR / "index.html"
UPSTREAM_FIELDS = ("base_url", "enabled", "weight", "protocols", "health_path", "models_path",
                   "chat_path", "messages_path", "timeout", "probe_timeout", "rates",
                   "inject_stream_usage")
POOL_FIELDS = ("strategy", "model_match", "model_namespace", "failover_attempts", "prefer_native",
               "refresh_seconds", "models_refresh_seconds", "context_window_override",
               "quota_warn_ratio", "upstream_low_credits",
               "breaker_threshold", "breaker_cooldown", "pricing")
LIMIT_FIELDS = ("max_concurrency", "queue_timeout")


def _requested_n(payload: dict) -> int:
    """OpenAI 客户端的 n：只认大于 1 的整数，其余按 1 处理。"""
    n = payload.get("n")
    if isinstance(n, bool) or not isinstance(n, int) or n <= 1:
        return 1
    return n


def _combine_openai_choices(items: list[dict]) -> dict:
    """把 n 次单候选响应的 choices 合并成一个多候选响应，usage 累加。"""
    choices: list[dict] = []
    prompt = completion = 0
    for item in items:
        for choice in item.get("choices") or []:
            if not isinstance(choice, dict):
                continue
            entry = dict(choice)
            entry["index"] = len(choices)
            choices.append(entry)
        usage = item.get("usage") if isinstance(item.get("usage"), dict) else {}
        prompt += int(up_client.number(usage.get("prompt_tokens")) or 0)
        completion += int(up_client.number(usage.get("completion_tokens")) or 0)
    merged = dict(items[0])
    merged["choices"] = choices
    merged["usage"] = {"prompt_tokens": prompt, "completion_tokens": completion,
                       "total_tokens": prompt + completion}
    return merged


def _supplied_key(request: Request) -> str:
    auth = request.headers.get("authorization") or ""
    if auth[:7].lower() == "bearer ":
        token = auth[7:].strip()
        if token:
            return token
    return (request.headers.get("x-api-key") or "").strip()


def _error(protocol: str, message: str, status: int, type_: str, code: str | None = None,
           headers: dict[str, str] | None = None):
    if protocol == "anthropic":
        return JSONResponse(status_code=status, headers=headers,
                            content={"type": "error", "error": {"type": type_, "message": message}})
    return JSONResponse(status_code=status, headers=headers,
                        content={"error": {"message": message, "type": type_, "code": code}})


def _retryable(status: int) -> bool:
    """这个状态码说明「换个上游可能就好了」：限流、超时、服务端错误。"""
    return status in (408, 429) or status >= 500


def merge_usage(target: dict, payload: dict) -> None:
    """把一个响应体/事件里的 usage 与顶层 credit 合并进 target（后出现的覆盖先出现的）。"""
    containers = [payload]
    message = payload.get("message")
    if isinstance(message, dict):
        containers.append(message)  # Anthropic 的 message_start 把 usage 放在 message 里
    for container in containers:
        usage = container.get("usage")
        if isinstance(usage, dict):
            for name, value in usage.items():
                if up_client.number(value) is not None:
                    target[name] = value
        for name in ("credit", "credits", "cost_credit"):
            if up_client.number(container.get(name)) is not None:
                target[name] = container[name]


def usage_from_body(body: bytes) -> dict:
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return {}
    if not isinstance(payload, dict):
        return {}
    usage: dict = {}
    merge_usage(usage, payload)
    return usage


def add_usage(target: dict, extra: dict) -> None:
    """累加多次调用的 usage（n>1 时用）。"""
    for name, value in extra.items():
        if up_client.number(value) is not None:
            target[name] = float(target.get(name) or 0) + float(value)


class UsageCollector:
    """从上游的事件流里收集 usage 记账，不改动透传的字节。"""

    def __init__(self) -> None:
        self._reader = SseReader()
        self.usage: dict = {}

    def feed(self, chunk: bytes) -> None:
        for _event, data in self._reader.feed(chunk):
            self._data(data)

    def flush(self) -> None:
        for _event, data in self._reader.flush():
            self._data(data)

    def _data(self, data: str) -> None:
        if data == "[DONE]":
            return
        try:
            payload = json.loads(data)
        except json.JSONDecodeError:
            return
        if isinstance(payload, dict):
            merge_usage(self.usage, payload)


def _upstream_body(raw: bytes, payload: dict, client_protocol: str, upstream_protocol: str,
                   up: Upstream, stream: bool) -> bytes:
    """原样透传优先：只有需要协议转换或注入 stream_options 时才重新序列化。"""
    if client_protocol != upstream_protocol:
        converted = translate.build_upstream_request(
            client_protocol, upstream_protocol, payload,
            inject_stream_usage=up.inject_stream_usage and stream)
        return json.dumps(converted, ensure_ascii=False).encode("utf-8")
    if stream and client_protocol == "openai" and up.inject_stream_usage:
        existing = payload.get("stream_options")
        options = dict(existing) if isinstance(existing, dict) else {}
        options["include_usage"] = True
        return json.dumps({**payload, "stream_options": options}, ensure_ascii=False).encode("utf-8")
    return raw


def _quota_headers(pool: Pool, key: ClientKey, model: str | None = None) -> dict[str, str]:
    """把 key 的额度状态与告警随响应头带给客户端（流式响应只能带请求那一刻的状态）。"""
    usage = pool.key_usage(key)
    headers = {"x-poolgate-key-used": str(usage["used_credits"])}
    if usage["quota_credits"] is not None:
        headers["x-poolgate-key-quota"] = str(usage["quota_credits"])
        headers["x-poolgate-key-remaining"] = str(usage["remaining_credits"])
    warnings = pool.warnings(key, model)
    if warnings:
        headers["x-poolgate-warning"] = ",".join(warnings)
    return headers


def _stream(response, conn, pool: Pool, key: ClientKey, up: Upstream, model: str, status: int,
            client_protocol: str, upstream_protocol: str, lease: Lease,
            upstream_model: str | None = None) -> Iterator[bytes]:
    collector = UsageCollector()
    translator = translate.make_stream_translator(client_protocol, upstream_protocol, model)
    completed = False
    try:
        for chunk in up_client.iter_body(response, conn):
            collector.feed(chunk)
            if translator is None:
                yield chunk
            else:
                out = translator.feed(chunk)
                if out:
                    yield out
        completed = True
        collector.flush()
        if translator is not None:
            tail = translator.close()
            if tail:
                yield tail
    finally:
        # 连接由 iter_body 自己收尾（放回连接池或关闭），这里只归还并发名额并记账。
        lease.release()
        if completed:
            pool.note_result(up, status < 400)
        pool.record(key=key, up=up, model=model, usage=collector.usage, ok=status < 400,
                    upstream_model=upstream_model)


ADMIN_SESSION_TTL = 7 * 24 * 3600  # 登录会话有效期（秒）


def _secret_eq(expected: str, supplied: str) -> bool:
    """定长比较口令类字符串；非 ASCII 也不炸。

    hmac.compare_digest 对 str 只接受纯 ASCII：Authorization 或登录用户名里
    只要带一个汉字，它就会抛 TypeError，整条请求变成 500（正确行为应是 403/401）。
    统一按 UTF-8 字节比较：既保持恒定时间，又不会把「输错」变成「崩了」。
    """
    return hmac.compare_digest(str(expected).encode("utf-8"), str(supplied).encode("utf-8"))


def _admin_ok(pool: Pool, request: Request) -> bool:
    """管理鉴权：口令（环境变量 / 配置哈希）或用户名密码登录后签发的会话 token。"""
    supplied = _supplied_key(request)
    if not supplied:
        return False
    env_token = os.environ.get("POOLGATE_ADMIN_TOKEN") or ""
    if env_token and _secret_eq(env_token, supplied):
        return True
    expected = pool.config.admin_token_sha256
    if expected and _secret_eq(expected, hash_key(supplied)):
        return True
    return pool.state.admin_session_valid(supplied)


async def _json_object(request: Request):
    try:
        payload = json.loads(await request.body())
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None, _error("openai", "request body is not valid JSON", 400, "invalid_request_error")
    if not isinstance(payload, dict):
        return None, _error("openai", "request body must be a JSON object", 400, "invalid_request_error")
    return payload, None


def _key_view(pool: Pool, key: ClientKey) -> dict:
    """管理接口看到的 key：只给哈希前 8 位做提示，明文永远不出现在响应里。"""
    usage = pool.key_usage(key)
    return {
        "name": key.name,
        "enabled": key.enabled,
        "key_hint": key.digest[:8],
        "quota_credits": key.quota_credits,
        "used_credits": usage["used_credits"],
        "remaining_credits": usage["remaining_credits"],
        "models": list(key.models),
        "upstreams": list(key.upstreams),
        "model_quotas": key.model_quotas,
        "max_concurrency": key.max_concurrency,
        "rate_limit_per_minute": key.rate_limit_per_minute,
        "requests": usage["requests"],
        "errors": usage["errors"],
    }


def _secret_source(value: object) -> str:
    """配置里凭据字段的存放形态（只给类型，不给内容）。"""
    text = str(value or "")
    if not text:
        return "none"
    if text.startswith("env:"):
        return "env"
    if text.startswith("dpapi:"):
        return "dpapi"
    return "plain"


async def _refresh_loop(pool: Pool) -> None:
    """后台按 refresh_seconds 刷新上游额度，路由不必等 TTL 过期才看到新数。"""
    while True:
        await asyncio.sleep(max(1.0, pool.config.refresh_seconds))
        try:
            await pool.refresh()
        except Exception:
            logger.exception("后台刷新上游快照失败")


def _make_guard(config) -> "wbguard.WorkBuddyGuard | None":
    """按配置建 WorkBuddy 守护对象。

    没有 workbuddy 上游、或配置里把守护关了，就返回 None（面板上显示「未启用」）。
    """
    if not config.workbuddy.guard_enabled:
        return None
    upstream = next((u for u in config.upstreams
                     if u.name == "workbuddy" or u.quota_kind == "workbuddy"), None)
    if upstream is None:
        return None
    auth_dir = Path(config.workbuddy.auth_dir) if config.workbuddy.auth_dir else \
        wbguard.default_auth_dir(config.source.parent)
    return wbguard.WorkBuddyGuard(
        upstream.base_url, upstream.api_key, auth_dir,
        login_proxy_port=config.workbuddy.login_proxy_port,
        probe_interval=config.workbuddy.probe_interval,
        data_dir=config.source.parent / "data",
    )


async def _guard_loop(guard, interval: float) -> None:
    """后台按节奏探测 WorkBuddy 账号：掉线就自愈，需要重登就在面板上提示。

    起来就先探一次：启动后第一分钟就能看到真实状态，而不是等满一个周期。
    """
    while True:
        try:
            await asyncio.to_thread(guard.check)
        except Exception:
            logger.exception("WorkBuddy 守护探测失败")
        await asyncio.sleep(max(5.0, interval))


def _probe_one_model(up: Upstream, model_id: str, timeout: float = 40.0) -> dict:
    """给某个上游发一条最小对话请求，检测该模型此刻是否真的可用（面板「检测连通性」）。"""
    label = SOURCE_LABELS.get(up.name, up.name)
    base = {"id": model_id, "source": up.name, "source_label": label}
    if "openai" not in up.protocols:
        return dict(base, ok=False, status=0, ms=0, error="该上游不是 OpenAI 协议，跳过检测")
    path = getattr(up, "chat_path", "") or "/v1/chat/completions"
    url = up.base_url.rstrip("/") + path
    payload = {"model": model_id, "messages": [{"role": "user", "content": "ping"}],
               "max_tokens": 16, "stream": False}
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if up.api_key:
        headers["Authorization"] = "Bearer " + up.api_key
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST", headers=headers)
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            status = resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        status = exc.code
    except Exception as exc:
        return dict(base, ok=False, status=0, ms=int((time.time() - started) * 1000),
                    error="请求失败：%s" % exc)
    elapsed = int((time.time() - started) * 1000)
    if status < 400:
        return dict(base, ok=True, status=status, ms=elapsed, error="")
    detail = ""
    try:
        data = json.loads(raw.decode("utf-8", "replace") or "{}")
        err_obj = data.get("error") if isinstance(data, dict) else None
        if isinstance(err_obj, dict):
            detail = str(err_obj.get("message") or "")
        elif err_obj:
            detail = str(err_obj)
        elif isinstance(data, dict):
            detail = str(data.get("message") or data.get("msg") or "")
    except json.JSONDecodeError:
        detail = raw.decode("utf-8", "replace").strip()[:160]
    return dict(base, ok=False, status=status, ms=elapsed, error=(detail or "HTTP %d" % status)[:200])


def _checkin_http(base: str, method: str, path: str, payload: dict | None = None,
                  timeout: float = 30.0) -> tuple[int, object]:
    """同步调签到服务（credit-checkin）的 HTTP 接口；调用方用 asyncio.to_thread 包住。"""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(base.rstrip("/") + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            status = resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        status = exc.code
    except Exception as exc:
        return 0, {"error": str(exc)}
    try:
        return status, json.loads(raw.decode("utf-8", "replace") or "{}")
    except json.JSONDecodeError:
        return status, {"raw": raw.decode("utf-8", "replace")[:200]}


def _checkin_autoprov(base: str) -> None:
    """签到服务启动后的自动初始化：补凭据 → 启用并注册每日定时 → 补跑今天一次。

    为什么要做：签到服务的凭据必须存在它自己的保险库里，之前没人去点「获取凭据」，
    每天定时任务跑起来全是「跳过 3」——看着有自动签到，实际上什么都没领。这里
    在网关启动后自动把缺的补上，用户双击 EXE 就能签。
    """
    status, accounts = _checkin_http(base, "GET", "/api/accounts")
    if status != 200 or not isinstance(accounts, dict):
        return
    items = accounts.get("items") or []
    for it in items:
        if not isinstance(it, dict):
            continue
        if not it.get("enabled") or it.get("unsupported") or it.get("has_credential"):
            continue
        query = urllib.parse.urlencode({"platform": it.get("platform", ""),
                                        "version": it.get("version", ""),
                                        "id": it.get("id", "")})
        st, res = _checkin_http(base, "GET", "/api/autofill?" + query, timeout=120.0)
        if st == 200 and isinstance(res, dict) and res.get("ok"):
            logger.info("签到：自动获取凭据成功 %s（%s）", it.get("id", ""), res.get("identity") or "已获取")
        else:
            detail = res.get("error") if isinstance(res, dict) else res
            logger.info("签到：自动获取凭据未成功 %s → %s", it.get("id", ""), detail)

    # 计划任务：确保「配置里 enabled + 系统任务已注册」两者都对上（面板才显示已开启）
    st, sched = _checkin_http(base, "GET", "/api/schedule")
    if st == 200 and isinstance(sched, dict):
        task = sched.get("task") if isinstance(sched.get("task"), dict) else {}
        if not sched.get("enabled") or not task.get("registered"):
            payload = {"action": "install", "enabled": True,
                       "time": sched.get("time") or "10:20",
                       "second_time": sched.get("second_time") or "15:00"}
            st2, res2 = _checkin_http(base, "POST", "/api/schedule", payload, timeout=60.0)
            msg = res2.get("message") if isinstance(res2, dict) else res2
            logger.info("签到：启用并注册每日定时 %s → %s", payload["time"], msg)

    # 补跑一次今天：plan 自带去重（已成功/已领的不会重复请求），未签的账号会被带上
    st, ran = _checkin_http(base, "POST", "/api/run", {}, timeout=180.0)
    if st == 200 and isinstance(ran, dict):
        logger.info("签到：启动补跑 → %s", ran.get("message") or "")


async def _checkin_bootstrap(config) -> None:
    """等签到服务就绪（最多约 30 秒），然后自动补凭据/定时任务/补跑一次。

    开发态可能根本没起签到服务：等不到就直接安静退出，不影响网关其它功能。
    """
    if not config.checkin_enabled or not config.checkin_base_url:
        return
    base = config.checkin_base_url
    ready = False
    for _ in range(20):
        status, _ = await asyncio.to_thread(_checkin_http, base, "GET", "/api/accounts", None, 5.0)
        if status == 200:
            ready = True
            break
        await asyncio.sleep(1.5)
    if not ready:
        return
    try:
        await asyncio.to_thread(_checkin_autoprov, base)
    except Exception:
        logger.exception("签到自动初始化失败")


def create_app(config_path: str | None = None) -> FastAPI:
    pool = Pool(load(config_path))
    guard = _make_guard(pool.config)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        task = asyncio.create_task(_refresh_loop(pool))
        guard_task = asyncio.create_task(_guard_loop(guard, pool.config.workbuddy.guard_interval)) \
            if guard is not None else None
        # WorkBuddy 桌面端登录态单向镜像到 wb2api auths：只让桌面端续期，
        # 避免两边各自 refresh 轮换 refresh token 互相吊销（12153 死循环）。
        wb_sync_task = None
        wb_up = next((u for u in pool.config.upstreams
                      if u.name == "workbuddy" or u.quota_kind == "workbuddy"), None)
        if wb_up is not None:
            wb_auth_dir = Path(pool.config.workbuddy.auth_dir) if pool.config.workbuddy.auth_dir else \
                wbguard.default_auth_dir(pool.config.source.parent)
            wb_sync_task = asyncio.create_task(wbsync.sync_loop(
                wb_auth_dir, wb_api_base=wb_up.base_url, api_key=wb_up.api_key))
        # 签到服务若在跑，启动后自动补凭据 / 注册每日定时 / 补跑今天（见 _checkin_autoprov）
        checkin_task = asyncio.create_task(_checkin_bootstrap(pool.config))
        pool.notifier.start()
        try:
            yield
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
            if guard_task is not None:
                guard_task.cancel()
                with suppress(asyncio.CancelledError):
                    await guard_task
            if wb_sync_task is not None:
                wb_sync_task.cancel()
                with suppress(asyncio.CancelledError):
                    await wb_sync_task
            checkin_task.cancel()
            with suppress(asyncio.CancelledError):
                await checkin_task
            pool.notifier.stop()

    app = FastAPI(title="PoolGate", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    def require_key(request: Request, protocol: str = "openai"):
        pool.maybe_reload()  # 配置文件改过了就在这里热加载，客户端无感
        key = pool.authenticate(_supplied_key(request))
        if key is None:
            return None, _error(protocol, "invalid api key", 401, "authentication_error", "invalid_api_key")
        return key, None

    def require_admin(request: Request):
        pool.maybe_reload()
        if not _admin_ok(pool, request):
            return _error("openai", "需要管理员登录（或管理口令）",
                          403, "permission_error", "admin_forbidden")
        return None

    def raw_config():
        try:
            return read_raw(pool.config.source), None
        except ConfigError as exc:
            return None, _error("openai", f"读配置文件失败：{exc}", 500, "api_error")

    def commit_config(raw: dict, response: dict, status: int = 200):
        """先校验再写回配置并热加载：写坏了配置会把网关撂倒，所以宁可先拒。"""
        try:
            parse(raw, pool.config.source)
        except ConfigError as exc:
            return _error("openai", f"配置不合法：{exc}", 400, "invalid_request_error")
        write_raw(pool.config.source, raw)
        pool.reload()
        return JSONResponse(status_code=status, content=response)

    @app.get("/")
    async def dashboard():
        if not WEB_INDEX.is_file():
            return _error("openai", "网页控制台文件缺失（poolgate/web/index.html）", 500, "api_error")
        return FileResponse(WEB_INDEX, media_type="text/html; charset=utf-8",
                            headers={"Cache-Control": "no-store"})

    @app.get("/favicon.ico")
    async def favicon():
        return Response(status_code=204)

    @app.get("/healthz")
    async def healthz():
        snapshot = pool.snapshot()
        rows = snapshot["upstreams"]
        return {
            "ok": True,
            "pool_ready": any(r["healthy"] for r in rows if r["enabled"]),
            "total_credits": snapshot["total_credits"],
            "upstreams": [{"name": r["name"], "enabled": r["enabled"], "healthy": r["healthy"],
                           "error": r["error"], "circuit": r["circuit"]} for r in rows],
        }

    @app.get("/v1/models")
    async def models(request: Request):
        key, err = require_key(request)
        if err:
            return err
        await pool.refresh()
        entries, seen = [], set()
        for up in pool.config.upstreams:
            snap = pool.snapshots[up.name]
            if not up.enabled or not snap.healthy or not pool.key_allows_upstream(key, up):
                continue
            for entry in snap.model_entries:
                model_id = entry["id"]
                public_id = pool.public_model_id(up.name, model_id)
                if public_id in seen or not pool.key_allows_model(key, model_id):
                    continue
                seen.add(public_id)
                row = dict(entry)
                row.setdefault("object", "model")
                row.setdefault("owned_by", up.name)
                row["id"] = public_id
                row["upstream_model"] = model_id
                entries.append(row)
        return {"object": "list", "data": entries}

    @app.get("/v1/quota")
    async def quota(request: Request):
        key, err = require_key(request)
        if err:
            return err
        force = request.query_params.get("refresh", "").lower() in TRUTHY
        await pool.refresh(force=force)
        snapshot = pool.snapshot()
        snapshot["key"] = pool.key_usage(key)
        snapshot["warnings"] = pool.warnings(key)
        return snapshot

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request):
        return await forward(request, "openai")

    @app.post("/v1/messages")
    async def messages(request: Request):
        return await forward(request, "anthropic")

    @app.post("/v1/messages/count_tokens")
    async def count_tokens(request: Request):
        key, err = require_key(request, "anthropic")
        if err:
            return err
        raw = await request.body()
        try:
            payload = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return _error("anthropic", "request body is not valid JSON", 400, "invalid_request_error")
        if not isinstance(payload, dict):
            return _error("anthropic", "request body must be a JSON object", 400, "invalid_request_error")
        return {"input_tokens": translate.estimate_tokens(payload)}

    # ── 管理接口：网页控制台用（增删 key、上游配置、设置、账本与状态） ──

    @app.get("/admin/session")
    async def admin_session(request: Request):
        err = require_admin(request)
        if err:
            return err
        return {"ok": True, "password_set": bool(pool.config.admin_password_sha256),
                "username": pool.config.admin_username or ""}

    @app.get("/admin/auth-state")
    async def admin_auth_state():
        """登录页用：是否已设置用户名密码（不泄露哈希，也不泄露口令）。"""
        return {"password_set": bool(pool.config.admin_password_sha256),
                "username": pool.config.admin_username or "",
                "token_login_available": bool(pool.config.admin_token_sha256)}

    @app.post("/admin/setup")
    async def admin_setup(request: Request):
        """首次设置管理员用户名与密码：只允许在尚未设置时调用一次。"""
        payload, err = await _json_object(request)
        if err:
            return err
        if pool.config.admin_password_sha256:
            return _error("openai", "管理员账号密码已设置；如需修改请用旧密码登录后在设置页改",
                          409, "invalid_request_error", "already_configured")
        username = str(payload.get("username") or "").strip()
        password = str(payload.get("password") or "")
        if not username:
            return _error("openai", "用户名不能为空", 400, "invalid_request_error")
        if len(password) < 6:
            return _error("openai", "密码至少 6 位", 400, "invalid_request_error")
        raw, err = raw_config()
        if err:
            return err
        salt = secrets.token_hex(16)
        section = raw.setdefault("admin", {})
        section["username"] = username
        section["password_salt"] = salt
        section["password_sha256"] = hash_password(password, salt)
        return commit_config(raw, {"ok": True, "username": username}, 201)

    @app.post("/admin/login")
    async def admin_login(request: Request):
        """用户名 + 密码登录：校验通过签发会话 token（明文口令不留存）。"""
        payload, err = await _json_object(request)
        if err:
            return err
        cfg = pool.config
        if not cfg.admin_password_sha256:
            return _error("openai", "尚未设置管理员账号密码，请先完成首次设置",
                          409, "invalid_request_error", "setup_required")
        username = str(payload.get("username") or "").strip()
        password = str(payload.get("password") or "")
        ok = _secret_eq(cfg.admin_username, username) and _secret_eq(
            cfg.admin_password_sha256, hash_password(password, cfg.admin_password_salt))
        if not ok:
            return _error("openai", "用户名或密码不正确", 401, "authentication_error", "invalid_credentials")
        token = "pgadm-" + secrets.token_urlsafe(24)
        pool.state.admin_session_create(token, ADMIN_SESSION_TTL)
        return {"ok": True, "token": token, "expires_in": ADMIN_SESSION_TTL,
                "username": cfg.admin_username}

    @app.post("/admin/logout")
    async def admin_logout(request: Request):
        supplied = _supplied_key(request)
        if supplied:
            pool.state.admin_session_drop(supplied)
        return {"ok": True}

    @app.api_route("/admin/checkin/{path:path}", methods=["GET", "POST"])
    async def admin_checkin_proxy(path: str, request: Request):
        """把签到服务（credit-checkin）的 API 代理到统一面板下。

        签到服务是独立进程，本面板只做转发与鉴权：它自己的凭据库、计划任务、
        历史都留在它那边，这里不复制也不落盘。
        """
        err = require_admin(request)
        if err:
            return err
        if not pool.config.checkin_enabled:
            return _error("openai", "签到功能已关闭（配置里的 checkin.enabled）", 503, "api_error")
        base = (pool.config.checkin_base_url or "").rstrip("/")
        if not base:
            return _error("openai", "未配置签到服务地址（配置里的 checkin.base_url）", 503, "api_error")
        target = base + "/" + path
        if request.url.query:
            target += "?" + request.url.query
        body = None
        if request.method == "POST":
            body = await request.body()
        req = urllib.request.Request(target, data=body, method=request.method,
                                     headers={"Content-Type": "application/json"})
        # 状态码必须原样透传：签到服务用 4xx/5xx + JSON 报错（ok:false），
        # 代理一律回 200 的话前端 api() 不会进错误分支，会误报「保存成功」之类。
        status_code = 200
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                raw = resp.read()
                ctype = resp.headers.get("Content-Type") or "application/json"
                status_code = resp.status
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            ctype = (exc.headers.get("Content-Type") if exc.headers else None) or "application/json"
            status_code = exc.code
        except Exception as exc:
            return _error("openai", f"签到服务不可用：{exc}", 503, "api_error", "checkin_unavailable")
        return Response(content=raw, media_type=ctype.split(";")[0].strip(), status_code=status_code)

    @app.get("/admin/workbuddy/status")
    async def admin_wb_status(request: Request):
        """WorkBuddy 账号守护状态：掉线了没、自愈了没、要不要重新扫码。

        带 ?refresh=1 时先探一次再返回（面板上的「立即检测」按钮用）。
        """
        err = require_admin(request)
        if err:
            return err
        if guard is None:
            return {"state": "disabled", "reason_text": "守护未启用", "accounts": [], "events": []}
        if request.query_params.get("refresh") in ("1", "true", "yes"):
            await asyncio.to_thread(guard.check)
        return await asyncio.to_thread(guard.status)

    @app.post("/admin/workbuddy/refresh")
    async def admin_wb_refresh(request: Request):
        """手动强制刷新一次 token（RT 还活着时能直接把账号救回来）。"""
        err = require_admin(request)
        if err:
            return err
        if guard is None:
            return _error("openai", "WorkBuddy 守护未启用", 503, "api_error")
        payload, err = await _json_object(request)
        if err:
            return err
        return await asyncio.to_thread(guard.refresh, str(payload.get("uid") or ""))

    @app.post("/admin/workbuddy/login/start")
    async def admin_wb_login_start(request: Request):
        """发起扫码登录：生成设备流 state 与本地登录页地址。"""
        err = require_admin(request)
        if err:
            return err
        if guard is None:
            return _error("openai", "WorkBuddy 守护未启用", 503, "api_error")
        return await asyncio.to_thread(guard.start_login)

    @app.post("/admin/workbuddy/login/poll")
    async def admin_wb_login_poll(request: Request):
        """轮询扫码结果：拿到 token 就写账号文件并让 wb2api 复活账号。"""
        err = require_admin(request)
        if err:
            return err
        if guard is None:
            return _error("openai", "WorkBuddy 守护未启用", 503, "api_error")
        return await asyncio.to_thread(guard.poll_login)

    @app.post("/admin/shutdown")
    async def admin_shutdown(request: Request):
        """退出 PoolGate：主控收到后收掉所有后台服务（EXE 一并退出）。"""
        err = require_admin(request)
        if err:
            return err
        from . import launcher
        launcher.request_stop()
        return {"ok": True, "message": "PoolGate 正在退出，后台服务会一并关闭"}

    @app.get("/admin/config")
    async def admin_config(request: Request):
        err = require_admin(request)
        if err:
            return err
        raw, err = raw_config()
        if err:
            return err
        raw_upstreams = {u.get("name"): u for u in raw.get("upstreams") or [] if isinstance(u, dict)}
        upstreams = []
        for up in pool.config.upstreams:
            raw_up = raw_upstreams.get(up.name) or {}
            upstreams.append({
                "name": up.name,
                "base_url": up.base_url,
                "enabled": up.enabled,
                "weight": up.weight,
                "protocols": list(up.protocols),
                "quota_kind": up.quota_kind,
                "health_path": up.health_path,
                "timeout": up.timeout,
                "rates": up.rates,
                "inject_stream_usage": up.inject_stream_usage,
                "api_key_set": bool(up.api_key),
                "api_key_source": _secret_source(raw_up.get("api_key")),
            })
        raw_admin = raw.get("admin") or {}
        if raw_admin.get("token_sha256"):
            admin_source = "token_sha256"
        elif raw_admin.get("token_env"):
            admin_source = "token_env"
        elif raw_admin.get("token_dpapi"):
            admin_source = "token_dpapi"
        elif os.environ.get("POOLGATE_ADMIN_TOKEN"):
            admin_source = "env:POOLGATE_ADMIN_TOKEN"
        else:
            admin_source = "none"
        raw_notify = raw.get("notify") or {}
        raw_email = raw_notify.get("email") if isinstance(raw_notify.get("email"), dict) else {}
        notify = pool.config.notify
        return {
            "listen": {"host": pool.config.host, "port": pool.config.port},
            "state_file": str(pool.config.state_file) if pool.config.state_file else "",
            "admin": {"source": admin_source},
            "limits": {"max_concurrency": pool.config.max_concurrency,
                       "queue_timeout": pool.config.queue_timeout},
            "pool": {
                "refresh_seconds": pool.config.refresh_seconds,
                "models_refresh_seconds": pool.config.models_refresh_seconds,
                "context_window_override": pool.config.context_window_override,
                "strategy": pool.config.strategy,
                "model_match": pool.config.model_match,
                "model_namespace": pool.config.model_namespace,
                "failover_attempts": pool.config.failover_attempts,
                "prefer_native": pool.config.prefer_native,
                "quota_warn_ratio": pool.config.quota_warn_ratio,
                "upstream_low_credits": pool.config.upstream_low_credits,
                "breaker_threshold": pool.config.breaker_threshold,
                "breaker_cooldown": pool.config.breaker_cooldown,
                "pricing": pool.config.pricing,
            },
            "notify": {
                "min_interval": notify.min_interval,
                "timeout": notify.timeout,
                "webhook": {"url": notify.webhook_url, "headers": notify.webhook_headers},
                "feishu": {"url": notify.feishu_url},
                "email": {
                    "host": notify.email_host, "port": notify.email_port,
                    "username": notify.email_username, "from": notify.email_from,
                    "to": list(notify.email_to), "ssl": notify.email_ssl,
                    "starttls": notify.email_starttls,
                    "password_set": bool(notify.email_password),
                    "password_source": _secret_source(raw_email.get("password")),
                },
            },
            "upstreams": upstreams,
            "keys": [_key_view(pool, key) for key in pool.config.keys],
        }

    @app.get("/admin/models")
    async def admin_models(request: Request):
        err = require_admin(request)
        if err:
            return err
        await pool.refresh()
        merged: dict[str, dict] = {}
        stale_upstreams: list[str] = []
        for up in pool.config.upstreams:
            snap = pool.snapshots[up.name]
            if not up.enabled:
                continue
            ready = snap.healthy and pool.circuit_state(snap) == "closed" and (
                snap.normalized is None or snap.normalized > 0)
            # 上游返回空列表时用上次的结果兜底（账号限流等），并标成 stale
            entries = snap.model_entries or snap.model_entries_last
            stale = not snap.model_entries and bool(snap.model_entries_last)
            if stale and up.name not in stale_upstreams:
                stale_upstreams.append(up.name)
            for entry in entries:
                model_id = entry["id"]
                public_id = pool.public_model_id(up.name, model_id)
                row = merged.setdefault(public_id, {"id": public_id, "owners": [], "available": False,
                                                    "upstream_model": model_id})
                if up.name not in row["owners"]:
                    row["owners"].append(up.name)
                if ready:
                    row["available"] = True
                if stale:
                    row["stale"] = True
                if row.get("consumption_rate") is None and entry.get("consumption_rate") is not None:
                    row["consumption_rate"] = entry.get("consumption_rate")
                if row.get("context_window") is None and entry.get("context_window") is not None:
                    row["context_window"] = entry.get("context_window")
        for row in merged.values():
            row["source_labels"] = [SOURCE_LABELS.get(owner, owner) for owner in row["owners"]]
        return {"models": sorted(merged.values(), key=lambda item: item["id"]),
                "stale_upstreams": stale_upstreams}

    @app.post("/admin/models/probe")
    async def admin_models_probe(request: Request):
        """逐个模型发一条最小对话请求，检测连通性（面板「模型列表 → 检测连通性」）。"""
        err = require_admin(request)
        if err:
            return err
        await pool.refresh()
        targets = []
        for up in pool.config.upstreams:
            snap = pool.snapshots[up.name]
            if not up.enabled:
                continue
            entries = snap.model_entries or snap.model_entries_last
            for entry in entries:
                model_id = entry.get("id")
                if isinstance(model_id, str) and model_id:
                    targets.append((up, model_id, pool.public_model_id(up.name, model_id)))
        sem = asyncio.Semaphore(6)

        async def run(up, model_id, public_id):
            async with sem:
                result = await asyncio.to_thread(_probe_one_model, up, model_id)
                result["id"] = public_id
                result["upstream_model"] = model_id
                return result

        results = await asyncio.gather(*(run(*target) for target in targets))
        return {"object": "model_probe", "total": len(results),
                "ok": sum(1 for r in results if r["ok"]), "results": list(results)}

    @app.get("/admin/keys")
    async def admin_keys(request: Request):
        err = require_admin(request)
        if err:
            return err
        return {"keys": [_key_view(pool, key) for key in pool.config.keys]}

    @app.post("/admin/keys")
    async def admin_create_key(request: Request):
        err = require_admin(request)
        if err:
            return err
        payload, err = await _json_object(request)
        if err:
            return err
        name = payload.get("name")
        if not isinstance(name, str) or not name.strip():
            return _error("openai", "name 不能为空", 400, "invalid_request_error")
        raw, err = raw_config()
        if err:
            return err
        keys_raw = raw.setdefault("keys", [])
        if any(isinstance(k, dict) and k.get("name") == name for k in keys_raw):
            return _error("openai", f"key '{name}' 已存在", 409, "invalid_request_error", "key_exists")
        given = payload.get("key")
        plain = given if isinstance(given, str) and given else generate_key()
        entry = {"name": name, "key_sha256": hash_key(plain)}
        for field in ("quota_credits", "models", "upstreams", "model_quotas", "enabled",
                      "max_concurrency", "rate_limit_per_minute"):
            if field in payload:
                entry[field] = payload[field]
        keys_raw.append(entry)
        return commit_config(raw, {"name": name, "key": plain}, 201)  # 明文只在这里出现一次

    @app.patch("/admin/keys/{name}")
    async def admin_patch_key(name: str, request: Request):
        err = require_admin(request)
        if err:
            return err
        payload, err = await _json_object(request)
        if err:
            return err
        raw, err = raw_config()
        if err:
            return err
        entry = next((k for k in raw.get("keys") or [] if isinstance(k, dict) and k.get("name") == name), None)
        if entry is None:
            return _error("openai", f"key '{name}' 不存在", 404, "invalid_request_error", "key_not_found")
        for field in ("enabled", "quota_credits", "models", "upstreams", "model_quotas",
                      "max_concurrency", "rate_limit_per_minute"):
            if field in payload:
                entry[field] = payload[field]
        response = {"name": name}
        rotated = payload.get("key")
        if payload.get("rotate") is True and not rotated:
            rotated = generate_key()
        if isinstance(rotated, str) and rotated:
            entry.pop("key", None)  # 换 key：只留哈希
            entry["key_sha256"] = hash_key(rotated)
            response["key"] = rotated
        return commit_config(raw, response)

    @app.delete("/admin/keys/{name}")
    async def admin_delete_key(name: str, request: Request):
        err = require_admin(request)
        if err:
            return err
        raw, err = raw_config()
        if err:
            return err
        keys_raw = raw.get("keys") or []
        entry = next((k for k in keys_raw if isinstance(k, dict) and k.get("name") == name), None)
        if entry is None:
            return _error("openai", f"key '{name}' 不存在", 404, "invalid_request_error", "key_not_found")
        remaining = [k for k in keys_raw if k is not entry]
        if not remaining:
            return _error("openai", "不能删除：至少要保留一把 key", 409, "invalid_request_error",
                          "key_delete_blocked")
        try:
            parsed = parse({**raw, "keys": remaining}, pool.config.source)
        except ConfigError as exc:
            return _error("openai", f"不能删除：{exc}", 409, "invalid_request_error", "key_delete_blocked")
        if not any(k.enabled for k in parsed.keys):
            return _error("openai", "不能删除：至少要保留一把启用的 key", 409, "invalid_request_error",
                          "key_delete_blocked")
        raw["keys"] = remaining
        return commit_config(raw, {"deleted": name})

    # ── 上游配置 ──

    @app.patch("/admin/upstreams/{name}")
    async def admin_patch_upstream(name: str, request: Request):
        err = require_admin(request)
        if err:
            return err
        payload, err = await _json_object(request)
        if err:
            return err
        raw, err = raw_config()
        if err:
            return err
        entry = next((u for u in raw.get("upstreams") or []
                      if isinstance(u, dict) and u.get("name") == name), None)
        if entry is None:
            return _error("openai", f"上游 '{name}' 不存在", 404, "invalid_request_error", "upstream_not_found")
        for field in UPSTREAM_FIELDS:
            if field in payload:
                entry[field] = payload[field]
        if "quota" in payload:
            quota = payload["quota"]
            if isinstance(quota, str):
                entry["quota"] = {"kind": quota}
            elif isinstance(quota, dict):
                entry["quota"] = quota
            else:
                return _error("openai", "quota 必须是字符串或对象", 400, "invalid_request_error")
        if "api_key" in payload:
            entry["api_key"] = payload["api_key"] if isinstance(payload["api_key"], str) else ""
        return commit_config(raw, {"updated": name})

    @app.post("/admin/upstreams")
    async def admin_create_upstream(request: Request):
        err = require_admin(request)
        if err:
            return err
        payload, err = await _json_object(request)
        if err:
            return err
        name = payload.get("name")
        if not isinstance(name, str) or not name.strip():
            return _error("openai", "name 不能为空", 400, "invalid_request_error")
        raw, err = raw_config()
        if err:
            return err
        upstreams_raw = raw.setdefault("upstreams", [])
        if any(isinstance(u, dict) and u.get("name") == name for u in upstreams_raw):
            return _error("openai", f"上游 '{name}' 已存在", 409, "invalid_request_error", "upstream_exists")
        entry: dict = {"name": name, "base_url": payload.get("base_url", "")}
        for field in UPSTREAM_FIELDS:
            if field in payload:
                entry[field] = payload[field]
        if "quota" in payload:
            quota = payload["quota"]
            entry["quota"] = {"kind": quota} if isinstance(quota, str) else quota
        if isinstance(payload.get("api_key"), str):
            entry["api_key"] = payload["api_key"]
        upstreams_raw.append(entry)
        return commit_config(raw, {"created": name}, 201)

    @app.delete("/admin/upstreams/{name}")
    async def admin_delete_upstream(name: str, request: Request):
        err = require_admin(request)
        if err:
            return err
        raw, err = raw_config()
        if err:
            return err
        upstreams_raw = raw.get("upstreams") or []
        entry = next((u for u in upstreams_raw if isinstance(u, dict) and u.get("name") == name), None)
        if entry is None:
            return _error("openai", f"上游 '{name}' 不存在", 404, "invalid_request_error", "upstream_not_found")
        remaining = [u for u in upstreams_raw if u is not entry]
        if not remaining:
            return _error("openai", "不能删除：至少要保留一个上游", 409, "invalid_request_error",
                          "upstream_delete_blocked")
        raw["upstreams"] = remaining
        return commit_config(raw, {"deleted": name})

    # ── 池设置与通知设置 ──

    @app.patch("/admin/pool")
    async def admin_patch_pool(request: Request):
        err = require_admin(request)
        if err:
            return err
        payload, err = await _json_object(request)
        if err:
            return err
        raw, err = raw_config()
        if err:
            return err
        pool_raw = raw.setdefault("pool", {})
        if not isinstance(pool_raw, dict):
            return _error("openai", "配置里的 pool 不是对象", 500, "api_error")
        for field in POOL_FIELDS:
            if field in payload:
                pool_raw[field] = payload[field]
        limits_raw = payload.get("limits")
        if isinstance(limits_raw, dict):
            limits_section = raw.setdefault("limits", {})
            if not isinstance(limits_section, dict):
                return _error("openai", "配置里的 limits 不是对象", 500, "api_error")
            for field in LIMIT_FIELDS:
                if field in limits_raw:
                    limits_section[field] = limits_raw[field]
        return commit_config(raw, {"updated": True})

    @app.patch("/admin/notify")
    async def admin_patch_notify(request: Request):
        err = require_admin(request)
        if err:
            return err
        payload, err = await _json_object(request)
        if err:
            return err
        raw, err = raw_config()
        if err:
            return err
        notify_raw = raw.setdefault("notify", {})
        if not isinstance(notify_raw, dict):
            return _error("openai", "配置里的 notify 不是对象", 500, "api_error")
        for field in ("min_interval", "timeout"):
            if field in payload:
                notify_raw[field] = payload[field]
        for channel in ("webhook", "feishu", "email"):
            patch = payload.get(channel)
            if not isinstance(patch, dict):
                continue
            section = notify_raw.setdefault(channel, {})
            if not isinstance(section, dict):
                section = {}
                notify_raw[channel] = section
            for field, value in patch.items():
                if channel == "email" and field == "password":
                    if isinstance(value, str) and value:
                        section["password"] = value  # 空串 = 不修改
                    continue
                section[field] = value
        return commit_config(raw, {"updated": True})

    @app.get("/admin/usage")
    async def admin_usage(request: Request):
        err = require_admin(request)
        if err:
            return err
        return pool.ledger()

    @app.get("/admin/upstreams")
    async def admin_upstreams(request: Request):
        err = require_admin(request)
        if err:
            return err
        force = request.query_params.get("refresh", "").lower() in TRUTHY
        await pool.refresh(force=force)
        return pool.snapshot()

    @app.post("/admin/reload")
    async def admin_reload(request: Request):
        err = require_admin(request)
        if err:
            return err
        return {"reloaded": pool.reload()}

    @app.get("/admin/pool")
    async def admin_pool(request: Request):
        err = require_admin(request)
        if err:
            return err
        return {"connections": dict(up_client.DEFAULT_POOL.stats),
                "idle": up_client.DEFAULT_POOL.idle_count(),
                "limits": {"max_concurrency": pool.config.max_concurrency,
                           "queue_timeout": pool.config.queue_timeout}}

    @app.post("/admin/notify/test")
    async def admin_notify_test(request: Request):
        err = require_admin(request)
        if err:
            return err
        if not pool.config.notify.enabled:
            return _error("openai", "没有配置任何通知渠道（notify.webhook / feishu / email）", 400,
                          "invalid_request_error", "notify_not_configured")
        results = await asyncio.to_thread(pool.notifier.send_now, "test", "这是一条测试通知")
        return {"ok": all(item.get("ok") for item in results), "results": results}

    async def forward(request: Request, protocol: str):
        key, err = require_key(request, protocol)
        if err:
            return err
        raw = await request.body()
        try:
            payload = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return _error(protocol, "request body is not valid JSON", 400, "invalid_request_error")
        if not isinstance(payload, dict):
            return _error(protocol, "request body must be a JSON object", 400, "invalid_request_error")
        model = payload.get("model")
        if not isinstance(model, str) or not model:
            return _error(protocol, "model is required", 400, "invalid_request_error")
        # 分家模式：带上游前缀的模型名只发那一家；转发给上游时用裸名，
        # 账本与配额仍按客户端用的（带前缀的）名字记，额度各花各的。
        namespace, upstream_model = pool.split_namespace(model)
        if namespace:
            payload = {**payload, "model": upstream_model}
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = _quota_headers(pool, key, model)
        n = _requested_n(payload)
        if n > MAX_N:
            return _error(protocol, f"n 最大支持 {MAX_N}", 400, "invalid_request_error",
                          "unsupported_parameter", headers)
        if not pool.key_allows_model(key, model):
            return _error(protocol, f"key '{key.name}' 不能使用模型 {model}", 403, "permission_error",
                          "model_not_allowed", headers)
        if pool.quota_exhausted(key):
            return _error(protocol, f"key '{key.name}' 的额度已用尽", 429, "insufficient_quota",
                          "key_quota_exhausted", headers)
        if pool.model_quota_exhausted(key, model):
            return _error(protocol, f"key '{key.name}' 在模型 {model} 上的额度已用尽", 429,
                          "insufficient_quota", "model_quota_exhausted", headers)
        if not pool.limits.check_rate(key):
            return _error(protocol, f"key '{key.name}' 超过每分钟请求上限", 429, "rate_limit_error",
                          "rate_limited", headers)
        try:
            lease = await pool.limits.acquire(key)
        except SlotTimeout:
            return _error(protocol, f"key '{key.name}' 并发已满且排队超时", 429, "rate_limit_error",
                          "concurrency_limited", headers)

        handed_off = False  # 流式响应把名额交给 _stream 释放
        try:
            await pool.refresh()
            attempts = pool.candidates(model, protocol, key)[: pool.config.failover_attempts]
            if not attempts:
                if namespace:
                    return _error(protocol,
                                  f"上游 {namespace} 接不了 {upstream_model}"
                                  f"（未启用 / 不健康 / 熔断中 / 额度为 0 / 未声明该模型）",
                                  503, "api_error", "no_upstream", headers)
                return _error(protocol, f"额度池里没有能接 {model}（{protocol}）的上游", 503, "api_error",
                              "no_upstream", headers)

            stream = bool(payload.get("stream"))
            if protocol == "openai" and n > 1 and stream:
                # 流式多候选只能交给原生 OpenAI 上游；需要协议转换的上游做不了
                native = [up for up in attempts if pool.upstream_protocol(up, protocol) == "openai"]
                if not native:
                    return _error(protocol, "stream 模式下 n>1 只支持原生 OpenAI 上游", 400,
                                  "invalid_request_error", "unsupported_parameter", headers)
                attempts = native
            forward_headers = {name: request.headers[name] for name in FORWARD_HEADERS if name in request.headers}
            last_error = ""
            for index, up in enumerate(attempts):
                upstream_protocol = pool.upstream_protocol(up, protocol)
                path = up.chat_path if upstream_protocol == "openai" else up.messages_path
                body = _upstream_body(raw, payload, protocol, upstream_protocol, up, stream)
                upstream_headers = dict(forward_headers)
                if upstream_protocol == "anthropic":
                    upstream_headers.setdefault("anthropic-version", ANTHROPIC_VERSION)
                if up.api_key:
                    upstream_headers["authorization"] = f"Bearer {up.api_key}"
                    if upstream_protocol == "anthropic":
                        upstream_headers["x-api-key"] = up.api_key
                try:
                    status, resp_headers, response, conn = await asyncio.to_thread(
                        up_client.send, up, "POST", path, body=body, headers=upstream_headers)
                except UpstreamError as exc:
                    last_error = str(exc)
                    pool.note_result(up, False)
                    pool.record_error(key=key, up=up, model=model)
                    continue
                if _retryable(status) and index < len(attempts) - 1:
                    detail = await asyncio.to_thread(up_client.read_all, response, conn)
                    last_error = f"{up.name} 返回 {status}：{detail[:200].decode('utf-8', 'replace')}"
                    pool.note_result(up, False)
                    pool.record_error(key=key, up=up, model=model)
                    continue
                break
            else:
                return _error(protocol, f"额度池里的上游全部失败：{last_error}", 502, "api_error",
                              "upstream_unavailable", headers)

            content_type = resp_headers.get("content-type") or "application/json"
            translated = upstream_protocol != protocol
            if stream and "text/event-stream" in content_type.lower():
                handed_off = True
                return StreamingResponse(
                    _stream(response, conn, pool, key, up, model, status, protocol, upstream_protocol,
                            lease, upstream_model),
                    status_code=status, headers=headers,
                    media_type="text/event-stream" if translated else content_type)
            # 上游没按流式返回（常见于它直接报错）：按非流式处理，别把 JSON 当事件流吐给客户端
            body_bytes = await asyncio.to_thread(up_client.read_all, response, conn)
            pool.note_result(up, status < 400)
            if translated:
                out = translate.response_dict(protocol, upstream_protocol, status, body_bytes, model)
                accounting = usage_from_body(body_bytes)  # 记账用上游原始 usage（转换后会丢掉 credit）
                if protocol == "openai" and n > 1 and status < 400:
                    # Anthropic 上游一次只给一个候选：再要 n-1 次，把 choices 合并成一个响应
                    items = [out]
                    for _ in range(n - 1):
                        try:
                            status_i, _headers_i, resp_i, conn_i = await asyncio.to_thread(
                                up_client.send, up, "POST", path, body=body, headers=upstream_headers)
                            raw_i = await asyncio.to_thread(up_client.read_all, resp_i, conn_i)
                        except UpstreamError as exc:
                            pool.record_error(key=key, up=up, model=model)
                            return _error(protocol, f"第 {len(items) + 1} 个候选请求失败：{exc}", 502,
                                          "api_error", "upstream_unavailable", headers)
                        if status_i >= 400:
                            pool.record_error(key=key, up=up, model=model)
                            return _error(protocol, f"第 {len(items) + 1} 个候选请求失败：上游返回 {status_i}",
                                          502, "api_error", "upstream_unavailable", headers)
                        items.append(translate.response_dict(protocol, upstream_protocol, status_i, raw_i, model))
                        add_usage(accounting, usage_from_body(raw_i))
                    out = _combine_openai_choices(items)
                out_bytes = json.dumps(out, ensure_ascii=False).encode("utf-8")
                pool.record(key=key, up=up, model=model, usage=accounting, ok=status < 400,
                            upstream_model=upstream_model)
                return Response(content=out_bytes, status_code=status, headers=headers,
                                media_type="application/json")
            pool.record(key=key, up=up, model=model, usage=usage_from_body(body_bytes), ok=status < 400,
                        upstream_model=upstream_model)
            return Response(content=body_bytes, status_code=status, headers=headers, media_type=content_type)
        finally:
            if not handed_off:
                lease.release()

    return app


app = create_app()
