"""额度池：上游健康/额度快照、统一 key 校验、选路与用量记账。"""
from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import random
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import upstream as up_client

# 上游名 → 展示名：额度池按账号展开后要标明每条额度来自哪家上游
SOURCE_LABELS = {"trae": "Trae", "workbuddy": "WorkBuddy"}
from .config import OTHER_PROTOCOL, ClientKey, Config, ConfigError, Upstream, load as load_config
from .keys import hash_key
from .limits import Limits
from .notify import Notifier
from .upstream import UpstreamError, number

logger = logging.getLogger("poolgate")


def _context_label(size: int) -> str:
    """把 token 数写成客户端习惯的短标签：1000000 → 1M，256000 → 256K。"""
    if size >= 1_000_000 and size % 1_000_000 == 0:
        return "%dM" % (size // 1_000_000)
    if size >= 1000 and size % 1000 == 0:
        return "%dK" % (size // 1000)
    return str(size)


def apply_context_override(row: dict, size: int) -> None:
    """把模型条目的上下文窗口统一写成 size（配置 pool.context_window_override）。

    覆盖各家叫法不一的字段：WorkBuddy 只给 context_length / max_allowed_size，
    Trae 给整套 context_window* / max_input_tokens。全写一遍，客户端读哪个都能拿到一致值。
    输出上限（max_output_tokens / max_completion_tokens）不动 —— 那是回答长度不是上下文。
    """
    if size <= 0:
        return
    label = _context_label(size)
    for key in ("context_length", "context_window", "context_window_default", "context_window_max",
                "max_input_tokens", "prompt_max_tokens", "max_allowed_size"):
        row[key] = size
    row["context_windows"] = [size]
    row["context_window_tiers"] = [{"label": label, "tokens": size}]
    row["context_window_labels"] = [label]


def _blank() -> dict:
    return {"requests": 0, "errors": 0, "used_credits": 0.0, "prompt_tokens": 0, "completion_tokens": 0}


class State:
    """用量账本。配了 state_file 就每次记账落盘（写临时文件再替换，避免写一半被读到）。"""

    def __init__(self, path: Path | None):
        self.path = path
        self.lock = threading.Lock()
        self.data: dict = {"keys": {}, "upstreams": {}, "models": {}, "admin_sessions": {}}
        if path and path.is_file():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                loaded = None
            if isinstance(loaded, dict):
                for group in self.data:
                    if isinstance(loaded.get(group), dict):
                        self.data[group] = loaded[group]

    def bucket(self, group: str, name: str) -> dict:
        row = self.data.setdefault(group, {}).setdefault(name, _blank())
        for key, value in _blank().items():
            row.setdefault(key, value)
        return row

    def key_model_bucket(self, key_name: str, model: str) -> dict:
        """某把 key 在某个模型上的账本（按模型限额就看它）。"""
        models = self.bucket("keys", key_name).setdefault("models", {})
        row = models.setdefault(model, _blank())
        for key, value in _blank().items():
            row.setdefault(key, value)
        return row

    def key_model_used(self, key_name: str, model: str) -> float:
        """只读取、不创建账本行（判定限额与告警时不该因为「看了一眼」就写状态）。"""
        row = self.data.get("keys", {}).get(key_name) or {}
        entry = (row.get("models") or {}).get(model) or {}
        value = entry.get("used_credits", 0.0)
        return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0.0

    # ── 管理会话：用户名+密码登录成功后签发 ────────────────

    def admin_session_create(self, token: str, ttl: float) -> None:
        with self.lock:
            sessions = self.data.setdefault("admin_sessions", {})
            now = time.time()
            for key, exp in list(sessions.items()):
                if isinstance(exp, (int, float)) and float(exp) < now:
                    sessions.pop(key, None)
            sessions[token] = now + ttl
            self.save()

    def admin_session_valid(self, token: str) -> bool:
        with self.lock:
            exp = (self.data.get("admin_sessions") or {}).get(token)
        if not isinstance(exp, (int, float)):
            return False
        if float(exp) < time.time():
            self.admin_session_drop(token)
            return False
        return True

    def admin_session_drop(self, token: str) -> None:
        with self.lock:
            sessions = self.data.setdefault("admin_sessions", {})
            if sessions.pop(token, None) is not None:
                self.save()

    def save(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)


@dataclass
class UpstreamState:
    name: str
    enabled: bool
    healthy: bool = False
    error: str = ""
    note: str = ""
    remaining: float | None = None
    normalized: float | None = None
    accounts_total: int = 0
    accounts_usable: int = 0
    # 账号级额度明细：额度池按账号展示并标注来源上游
    accounts: list = field(default_factory=list)
    model_entries: tuple[dict, ...] = ()
    model_entries_last: tuple[dict, ...] = ()
    quota_updated_at: float = 0.0
    models_updated_at: float = 0.0
    # 熔断：连续失败次数与开闸截止时刻
    consecutive_failures: int = 0
    circuit_open_until: float = 0.0


def model_names(model: str) -> tuple[str, ...]:
    """一个模型请求涉及的两种名字：客户端用的（可能带命名空间）与上游那边的裸名。

    分家模式（trae/GLM-5.3）下，授权、按模型限额、价目表都认这两种名字。
    """
    text = str(model or "")
    head, sep, tail = text.partition("/")
    if sep and tail:
        return text, tail
    return (text,)


def credits_from_usage(usage: dict, up: Upstream, model: str, pricing: dict,
                        upstream_model: str | None = None) -> float:
    """把上游返回的 usage 折算成 credits。

    优先用上游自带的 credit；没有就按价目表估算 —— 先看该上游自己的 rates，再看池级 pricing
    （都是每千 token 多少 credits）；都没有时记 0，不猜，账面保持「未计量」。
    """
    for name in ("credit", "credits", "cost_credit"):
        value = number(usage.get(name))
        if value is not None:
            return value
    names = [model] + ([upstream_model] if upstream_model and upstream_model != model else [])
    rates = None
    for name in names:
        rates = up.rates.get(name)
        if isinstance(rates, dict):
            break
    if not isinstance(rates, dict):
        rates = up.rates.get("default")
    if not isinstance(rates, dict):
        for name in names:
            rates = pricing.get(name)
            if isinstance(rates, dict):
                break
    if not isinstance(rates, dict):
        rates = pricing.get("default")
    if not isinstance(rates, dict):
        return 0.0
    prompt = number(usage.get("prompt_tokens") or usage.get("input_tokens")) or 0.0
    completion = number(usage.get("completion_tokens") or usage.get("output_tokens")) or 0.0
    prompt_rate = number(rates.get("prompt")) or 0.0
    completion_rate = number(rates.get("completion")) or 0.0
    return round((prompt * prompt_rate + completion * completion_rate) / 1000.0, 6)


class Pool:
    def __init__(self, config: Config):
        self.config = config
        self.state = State(config.state_file)
        self.snapshots = {u.name: UpstreamState(name=u.name, enabled=u.enabled) for u in config.upstreams}
        self.limits = Limits(config)
        self._refresh_lock = asyncio.Lock()
        self._rr_lock = threading.Lock()
        self._rr_cursor = 0
        self._warned: set[str] = set()  # 已经记过日志的告警，避免每次请求刷屏
        self.notifier = Notifier(config.notify)
        self._config_signature = self._signature()

    # ── 配置热加载 ──────────────────────────────────────────

    def _signature(self) -> tuple[int, int] | None:
        try:
            stat = self.config.source.stat()
        except OSError:
            return None
        return stat.st_mtime_ns, stat.st_size

    def maybe_reload(self) -> bool:
        """配置文件变了就热加载，没变什么都不做（每个请求一次 stat，代价可忽略）。"""
        signature = self._signature()
        if signature is None or signature == self._config_signature:
            return False
        self._config_signature = signature  # 加载失败也记下，免得每个请求都重试并刷日志
        return self.reload()

    def reload(self) -> bool:
        """重新读配置。读失败时保留旧配置继续服务，只记日志。"""
        try:
            config = load_config(self.config.source)
        except ConfigError as exc:
            logger.error("配置热加载失败，继续用旧配置：%s", exc)
            return False
        snapshots = {}
        for up in config.upstreams:
            snap = self.snapshots.get(up.name) or UpstreamState(name=up.name, enabled=up.enabled)
            snap.enabled = up.enabled
            snapshots[up.name] = snap  # 同名上游保留已探到的额度与模型，不必从头再探
        self.snapshots = snapshots
        previous_notify = self.config.notify
        self.config = config
        if config.notify != previous_notify:
            self.notifier.stop()
            self.notifier = Notifier(config.notify)
            self.notifier.start()
        self.limits = Limits(config)  # 并发与速率上限按新配置重建（正在跑的请求继续用旧名额）
        if config.state_file != self.state.path:
            self.state.path = config.state_file
        self._config_signature = self._signature()
        logger.info("配置已热加载：%d 个上游，%d 把 key", len(config.upstreams), len(config.keys))
        return True

    def ledger(self) -> dict:
        with self.state.lock:
            return json.loads(json.dumps(self.state.data))

    # ── 快照 ────────────────────────────────────────────────

    async def refresh(self, *, force: bool = False) -> None:
        """按 TTL 刷新快照。并发请求只有一个真正去探测，其余等它。"""
        if not force and not self._due(time.time()):
            return
        async with self._refresh_lock:
            if not force and not self._due(time.time()):
                return  # 等锁期间别人已经刷过了
            await asyncio.gather(*(self._refresh_one(u) for u in self.config.upstreams if u.enabled))

    def _due(self, now: float) -> bool:
        return any(s.enabled and now - s.quota_updated_at >= self.config.refresh_seconds
                   for s in self.snapshots.values())

    def _decorate_models(self, up: Upstream, entries: tuple[dict, ...]) -> tuple[dict, ...]:
        """模型清单的展示层改写（入库快照前做一次，/v1/models 与面板共用）：

        - `pool.context_window_override` > 0 → 所有模型的上下文统一写成该值（现在是 100 万）；
        - 模型名称后标注来源：`Seed-Code（Trae）` / `xxx（WorkBuddy）`，`id` 不变。
        """
        size = self.config.context_window_override
        label = SOURCE_LABELS.get(up.name, up.name)
        suffix = "（%s）" % label
        out = []
        for entry in entries:
            row = dict(entry)
            if size > 0:
                apply_context_override(row, size)
            name = str(row.get("name") or "") or str(row.get("id") or "")
            if name and not name.endswith(suffix):
                row["name"] = name + suffix
            display = str(row.get("display_name") or "")
            if display and not display.endswith(suffix):
                row["display_name"] = display + suffix
            row["source"] = up.name
            row["source_label"] = label
            out.append(row)
        return tuple(out)

    async def _refresh_one(self, up: Upstream) -> None:
        snap = self.snapshots[up.name]
        now = time.time()
        healthy, detail = await asyncio.to_thread(up_client.probe_health, up)
        snap.healthy = healthy
        snap.error = "" if healthy else detail
        snap.quota_updated_at = now
        # 额度探测与健康探测**分开**：上游进程活着但账号全被禁用时（WorkBuddy 掉线的
        # 典型形态），/status 仍然能告诉我们「有哪些账号、各自什么状态、剩多少额度」——
        # 这正是账号额度池要展示的东西。所以这里不能在 unhealthy 时提前 return，
        # 否则 WorkBuddy 一掉线，它的账号就从池子里凭空消失了（用户看不到「谁掉了」）。
        # 探测失败时保留上一轮的额度值，只在 note 里说明。
        if up.quota_kind != "none":
            try:
                info = await asyncio.to_thread(up_client.fetch_quota, up)
            except UpstreamError as exc:
                snap.note = f"额度探测失败：{exc}"
            else:
                snap.note = ""
                snap.remaining = info.remaining
                snap.normalized = None if info.remaining is None else round(info.remaining * up.weight, 6)
                snap.accounts_total = info.accounts_total
                snap.accounts_usable = info.accounts_usable
                snap.accounts = list(info.accounts)
        if not healthy:
            return
        if not snap.model_entries or now - snap.models_updated_at >= self.config.models_refresh_seconds:
            try:
                entries = await asyncio.to_thread(up_client.fetch_models, up)
                snap.models_updated_at = now
                if entries:
                    entries = self._decorate_models(up, entries)
                    snap.model_entries = entries
                    snap.model_entries_last = entries
                    snap.note = ""
                else:
                    # 上游暂时返回空列表（例如账号被限流、没有可用账号）：路由仍按
                    # 「列表未知，不拦」处理，但保留上次结果，避免控制台的模型列表整片消失。
                    snap.model_entries = ()
                    snap.note = snap.note or "上游模型列表暂时为空，显示上次结果"
            except UpstreamError as exc:
                snap.note = snap.note or f"模型列表获取失败：{exc}"

    def snapshot(self) -> dict:
        rows, measured, unmeasured = [], [], []
        accounts: list[dict] = []
        for up in self.config.upstreams:
            snap = self.snapshots[up.name]
            if snap.normalized is not None:
                measured.append(snap.normalized)
            elif up.enabled:
                unmeasured.append(up.name)
            rows.append({
                "name": up.name,
                "enabled": up.enabled,
                "healthy": snap.healthy,
                "error": snap.error or snap.note,
                "quota_kind": up.quota_kind,
                "protocols": list(up.protocols),
                "weight": up.weight,
                "remaining_credits": snap.remaining,
                "normalized_credits": snap.normalized,
                "accounts_total": snap.accounts_total,
                "accounts_usable": snap.accounts_usable,
                "low_credits": self._is_low(snap),
                "circuit": self.circuit_state(snap),
                "consecutive_failures": snap.consecutive_failures,
                "open_until": int(snap.circuit_open_until),
                "models": len(snap.model_entries),
                "updated_at": int(snap.quota_updated_at),
            })
            for acc in snap.accounts:
                credits = acc.credits
                accounts.append({
                    "source": up.name,
                    "source_label": SOURCE_LABELS.get(up.name, up.name),
                    "account_id": acc.account_id,
                    "label": acc.label,
                    "credits": credits,
                    "normalized_credits": None if credits is None else round(credits * up.weight, 6),
                    "usable": acc.usable,
                    "state": acc.state,
                    "weight": up.weight,
                })
        accounts.sort(key=lambda r: (r["credits"] is None, -(r["credits"] or 0)))
        return {
            "object": "pool_quota",
            "total_credits": round(sum(measured), 6),
            "unmeasured_upstreams": unmeasured,
            "upstreams": rows,
            "accounts": accounts,
            "accounts_total": len(accounts),
            "accounts_usable": sum(1 for a in accounts if a["usable"]),
        }

    def _is_low(self, snap: UpstreamState) -> bool:
        threshold = self.config.upstream_low_credits
        return threshold > 0 and snap.normalized is not None and snap.normalized <= threshold

    # ── 熔断 ────────────────────────────────────────────────

    @staticmethod
    def circuit_state(snap: UpstreamState) -> str:
        return "open" if snap.circuit_open_until > time.time() else "closed"

    def note_result(self, up: Upstream, ok: bool) -> None:
        """记一次数据面结果：连续失败到阈值就开闸冷却一段时间，成功立刻复位。"""
        snap = self.snapshots.get(up.name)
        if snap is None:
            return
        if ok:
            snap.consecutive_failures = 0
            snap.circuit_open_until = 0.0
            return
        snap.consecutive_failures += 1
        threshold = self.config.breaker_threshold
        if threshold > 0 and snap.consecutive_failures >= threshold and snap.circuit_open_until <= time.time():
            snap.circuit_open_until = time.time() + self.config.breaker_cooldown
            logger.warning("上游 %s 连续失败 %d 次，熔断 %.0f 秒", up.name, snap.consecutive_failures,
                           self.config.breaker_cooldown)

    # ── 选路 ────────────────────────────────────────────────

    def split_namespace(self, model: str) -> tuple[str | None, str]:
        """把 "trae/GLM-5.3" 拆成 ("trae", "GLM-5.3")。

        只有前缀正好是某个已配置的上游名才算命名空间；像 "qoder/gpt-5" 这种
        上游自己的命名空间原样保留，交给上游解析。
        """
        text = str(model or "")
        head, sep, tail = text.partition("/")
        if not sep or not tail:
            return None, text
        for up in self.config.upstreams:
            if up.name.lower() == head.lower():
                return up.name, tail
        return None, text

    def public_model_id(self, upstream: str, model: str) -> str:
        """对外暴露的模型名：分家模式带上游前缀，plain 模式保持裸名。"""
        if self.config.model_namespace != "prefix":
            return model
        return f"{upstream}/{model}"

    def candidates(self, model: str, client_protocol: str, key: ClientKey) -> list[Upstream]:
        """能接这个请求的上游，按策略排好序：第一个是首选，其余用于失败转移。

        上游原生支持客户端协议最好；只会另一种协议的也能接（网关做协议互转）。
        """
        namespace, bare = self.split_namespace(model)
        native, translated, loose_native, loose_translated = [], [], [], []
        for up in self.config.upstreams:
            # 带命名空间的请求只发那一家（额度各花各的，不跨家转移）。
            if namespace and up.name != namespace:
                continue
            snap = self.snapshots[up.name]
            if not up.enabled or not snap.healthy:
                continue
            if self.circuit_state(snap) == "open":
                continue  # 熔断中：等冷却结束再试
            if not self.key_allows_upstream(key, up):
                continue
            known = {entry["id"] for entry in snap.model_entries}
            # 上游的模型列表只是「它自己声明支持什么」：strict 下没声明就不接单，
            # loose 下仍然接，但排在声明支持该模型的上游后面。
            loose = bool(known) and bare not in known
            if loose and self.config.model_match == "strict":
                continue
            if snap.normalized is not None and snap.normalized <= 0:
                continue  # 这个池子已经打空了
            if client_protocol in up.protocols:
                (loose_native if loose else native).append(up)
            elif OTHER_PROTOCOL[client_protocol] in up.protocols:
                (loose_translated if loose else translated).append(up)
        if self.config.prefer_native:
            ordered = self._ordered(native) + self._ordered(translated)
            fallback = self._ordered(loose_native) + self._ordered(loose_translated)
        else:
            ordered = self._ordered(native + translated)
            fallback = self._ordered(loose_native + loose_translated)
        return ordered + fallback

    @staticmethod
    def upstream_protocol(up: Upstream, client_protocol: str) -> str:
        """跟这个上游说话用哪种协议：原生优先，否则用另一种并由网关转换。"""
        if client_protocol in up.protocols:
            return client_protocol
        return OTHER_PROTOCOL[client_protocol]

    def _ordered(self, upstreams: list[Upstream]) -> list[Upstream]:
        strategy = self.config.strategy
        if strategy == "priority" or len(upstreams) < 2:
            return upstreams
        if strategy == "quota_first":
            return sorted(upstreams, key=lambda u: -(self.snapshots[u.name].normalized or 0.0))
        if strategy == "weighted":
            weights = [self.snapshots[u.name].normalized or 1.0 for u in upstreams]
            first = random.choices(upstreams, weights=weights, k=1)[0]
            rest = [u for u in upstreams if u is not first]
            return [first, *sorted(rest, key=lambda u: -(self.snapshots[u.name].normalized or 0.0))]
        with self._rr_lock:  # round_robin
            index = self._rr_cursor % len(upstreams)
            self._rr_cursor += 1
        return upstreams[index:] + upstreams[:index]

    # ── key ─────────────────────────────────────────────────

    def authenticate(self, supplied: str) -> ClientKey | None:
        if not supplied:
            return None
        digest = hash_key(supplied)
        for key in self.config.keys:
            if key.enabled and hmac.compare_digest(key.digest, digest):
                return key
        return None

    @staticmethod
    def key_allows_model(key: ClientKey, model: str) -> bool:
        if "*" in key.models:
            return True
        return any(name in key.models for name in model_names(model))

    @staticmethod
    def key_allows_upstream(key: ClientKey, up: Upstream) -> bool:
        return "*" in key.upstreams or up.name in key.upstreams

    def key_usage(self, key: ClientKey) -> dict:
        row = self.state.bucket("keys", key.name)
        used = row["used_credits"]
        ledger = row.get("models") or {}
        models = {}
        for name in sorted(set(ledger) | set(key.model_quotas)):
            bucket = ledger.get(name) or {}
            quota = key.model_quotas.get(name)
            model_used = float(bucket.get("used_credits", 0.0))
            models[name] = {
                "used_credits": round(model_used, 6),
                "quota_credits": quota,
                "remaining_credits": None if quota is None else round(max(0.0, quota - model_used), 6),
                "requests": int(bucket.get("requests", 0)),
            }
        return {
            "name": key.name,
            "quota_credits": key.quota_credits,
            "used_credits": round(used, 6),
            "remaining_credits": None if key.quota_credits is None else round(max(0.0, key.quota_credits - used), 6),
            "requests": row["requests"],
            "errors": row["errors"],
            "prompt_tokens": row["prompt_tokens"],
            "completion_tokens": row["completion_tokens"],
            "models": models,
        }

    def quota_exhausted(self, key: ClientKey) -> bool:
        if key.quota_credits is None:
            return False
        return self.state.bucket("keys", key.name)["used_credits"] >= key.quota_credits

    def model_quota_exhausted(self, key: ClientKey, model: str) -> bool:
        for name in model_names(model):
            quota = key.model_quotas.get(name)
            if quota is None:
                continue
            if self.state.key_model_used(key.name, name) >= quota:
                return True
        return False

    def warnings(self, key: ClientKey, model: str | None = None) -> list[str]:
        """当前该 key（及指定模型）触发的额度告警标签；新出现的标签记一次日志。"""
        tags: list[str] = []
        if key.quota_credits is not None:
            remaining = key.quota_credits - self.state.bucket("keys", key.name)["used_credits"]
            if remaining <= 0:
                tags.append("key_quota_exhausted")
            elif key.quota_credits > 0 and remaining / key.quota_credits <= self.config.quota_warn_ratio:
                tags.append("key_quota_low")
        for name, quota in key.model_quotas.items():
            if model is not None and name not in model_names(model):
                continue
            used = self.state.key_model_used(key.name, name)
            if used >= quota:
                tags.append(f"model_quota_exhausted:{name}")
            elif quota > 0 and (quota - used) / quota <= self.config.quota_warn_ratio:
                tags.append(f"model_quota_low:{name}")
        if self.config.upstream_low_credits > 0:
            tags.extend(f"upstream_low:{up.name}" for up in self.config.upstreams
                        if self._is_low(self.snapshots[up.name]))
        for tag in tags:
            if tag not in self._warned:
                self._warned.add(tag)
                message = f"额度告警：{tag}（key={key.name}）"
                logger.warning(message)
                self.notifier.emit(tag, message)
        return tags

    # ── 记账 ────────────────────────────────────────────────

    @staticmethod
    def _accumulate(row: dict, prompt: int, completion: int, credits: float, ok: bool) -> None:
        row["requests"] += 1
        row["errors"] += 0 if ok else 1
        row["prompt_tokens"] += prompt
        row["completion_tokens"] += completion
        row["used_credits"] = round(row["used_credits"] + credits, 6)

    def record(self, *, key: ClientKey, up: Upstream, model: str, usage: dict, ok: bool,
               upstream_model: str | None = None) -> float:
        """记账并返回本次折算出的 credits（已按上游权重归一）。

        model 是客户端用的名字（分家模式带前缀，账本据此区分是哪一家）；
        upstream_model 是上游认识的裸名，只用来查价目表。
        """
        prompt = int(number(usage.get("prompt_tokens") or usage.get("input_tokens")) or 0)
        completion = int(number(usage.get("completion_tokens") or usage.get("output_tokens")) or 0)
        raw_credits = credits_from_usage(usage, up, model, self.config.pricing, upstream_model)
        normalized = round(raw_credits * up.weight, 6)
        name = model or "unknown"
        with self.state.lock:
            # 上游账本记它自己的 credits；key 与模型账本记归一后的口径，跨池子才可比。
            self._accumulate(self.state.bucket("keys", key.name), prompt, completion, normalized, ok)
            self._accumulate(self.state.bucket("models", name), prompt, completion, normalized, ok)
            self._accumulate(self.state.bucket("upstreams", up.name), prompt, completion, raw_credits, ok)
            self._accumulate(self.state.key_model_bucket(key.name, name), prompt, completion, normalized, ok)
            self.state.save()
        return normalized

    def record_error(self, *, key: ClientKey, up: Upstream, model: str) -> None:
        """上游没给出可用响应（连不上 / 可转移的错误）时只记失败次数。"""
        name = model or "unknown"
        with self.state.lock:
            for row in (self.state.bucket("keys", key.name), self.state.bucket("models", name),
                        self.state.bucket("upstreams", up.name),
                        self.state.key_model_bucket(key.name, name)):
                row["requests"] += 1
                row["errors"] += 1
            self.state.save()
