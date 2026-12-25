"""配置加载与校验。

配置文件位置：环境变量 POOLGATE_CONFIG 指向的 JSON；未设置时取项目根目录的 config.json。
内容不合法就启动失败，不做「猜个默认值继续跑」。
管理接口改配置时用 read_raw / write_raw：只动 keys，其余字段（含你不认识的字段）原样保留。
"""
from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from .keys import hash_key
from .secret import SecretError, resolve as resolve_secret

ROOT = Path(__file__).resolve().parent.parent


def _default_config_path() -> Path:
    """默认配置文件位置。

    打包成 EXE 后 __file__ 指向解包出来的 _internal 目录，配置要跟 EXE 放一起
    （用户能看见、能改），所以这时用 EXE 所在目录。
    """
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "config.json"
    return ROOT / "config.json"


DEFAULT_PATH = _default_config_path()

STRATEGIES = ("quota_first", "weighted", "round_robin", "priority")
MODEL_MATCHES = ("strict", "loose")
# 模型命名空间：prefix = 对外模型名带上游前缀（trae/GLM-5.3），同名模型分家；
# plain = 对外仍是裸名（老客户端不受影响）。两种模式下请求都认前缀。
MODEL_NAMESPACES = ("prefix", "plain")
PROTOCOLS = ("openai", "anthropic")
OTHER_PROTOCOL = {"openai": "anthropic", "anthropic": "openai"}
QUOTA_KINDS = ("trae", "workbuddy", "none")
HEX = "0123456789abcdef"


class ConfigError(Exception):
    """配置文件读不了或内容不合法。"""


@dataclass(frozen=True)
class Upstream:
    name: str
    base_url: str
    api_key: str = ""
    protocols: tuple[str, ...] = ("openai",)
    weight: float = 1.0
    enabled: bool = True
    quota_kind: str = "none"
    health_path: str = "/healthz"
    models_path: str = "/v1/models"
    chat_path: str = "/v1/chat/completions"
    messages_path: str = "/v1/messages"
    timeout: float = 300.0
    probe_timeout: float = 10.0
    # 每千 token 折多少 credits：{模型名或 "default": {"prompt": x, "completion": y}}
    rates: dict = field(default_factory=dict)
    inject_stream_usage: bool = False


@dataclass(frozen=True)
class ClientKey:
    name: str
    key: str = ""
    key_sha256: str = ""
    quota_credits: float | None = None
    models: tuple[str, ...] = ("*",)
    upstreams: tuple[str, ...] = ("*",)
    enabled: bool = True
    # 按模型限额：{模型名: credits 上限}，未列出的模型不受限
    model_quotas: dict = field(default_factory=dict)
    # 并发与速率：0 = 不限
    max_concurrency: int = 0
    rate_limit_per_minute: int = 0

    @property
    def digest(self) -> str:
        """鉴权时比对的 sha256：配了哈希用哈希，配了明文就现算。"""
        return self.key_sha256 or hash_key(self.key)


@dataclass(frozen=True)
class NotifyConfig:
    """额度告警的通知渠道：三个渠道各自可选，都留空 = 不通知。"""

    min_interval: float = 3600.0
    webhook_url: str = ""
    webhook_headers: dict = field(default_factory=dict)
    feishu_url: str = ""
    email_host: str = ""
    email_port: int = 25
    email_username: str = ""
    email_password: str = ""
    email_from: str = ""
    email_to: tuple[str, ...] = ()
    email_ssl: bool = False
    email_starttls: bool = False
    timeout: float = 10.0

    @property
    def enabled(self) -> bool:
        return bool(self.webhook_url or self.feishu_url or self.email_host)


@dataclass(frozen=True)
class WorkBuddyConfig:
    """WorkBuddy 守护：账号文件目录、登录页本地代理端口、探测开关与节奏。

    auth_dir 留空时按常见布局自动找（见 wbguard.default_auth_dir）。
    """

    auth_dir: str = ""
    login_proxy_port: int = 8780
    guard_enabled: bool = True
    guard_interval: float = 60.0
    # probe_interval 探活节奏（秒）：探活会真打一次上游（只读余额查询），
    # 比 guard_interval 稀疏得多——guard_interval 是本地读状态，探活是网络请求。
    probe_interval: float = 900.0


@dataclass(frozen=True)
class Config:
    host: str
    port: int
    state_file: Path | None
    refresh_seconds: float
    models_refresh_seconds: float
    # 统一的上下文长度（token）；0 = 不覆盖、按上游声明。设成 1000000 即所有模型都按 100 万展示
    context_window_override: int
    strategy: str
    model_match: str
    model_namespace: str
    failover_attempts: int
    prefer_native: bool
    quota_warn_ratio: float
    upstream_low_credits: float
    breaker_threshold: int
    breaker_cooldown: float
    max_concurrency: int
    queue_timeout: float
    # 池级价目表：{模型名或 "default": {"prompt": x, "completion": y}}，每千 token 折多少 credits
    pricing: dict
    admin_token_sha256: str
    # 用户名 + 密码登录：配置里只存哈希与 salt
    admin_username: str
    admin_password_sha256: str
    admin_password_salt: str
    # 签到服务（credit-checkin）：统一面板通过它代理签到 API
    checkin_base_url: str
    checkin_enabled: bool
    workbuddy: WorkBuddyConfig
    notify: NotifyConfig
    upstreams: tuple[Upstream, ...]
    keys: tuple[ClientKey, ...]
    source: Path


def _text(value: object, field_name: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value.strip()):
        raise ConfigError(f"{field_name} 必须是非空字符串")
    return value.strip()


def _number(value: object, field_name: str, *, minimum: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{field_name} 必须是数字")
    if minimum is not None and value < minimum:
        raise ConfigError(f"{field_name} 不能小于 {minimum}")
    return float(value)


def _flag(value: object, field_name: str, default: bool) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ConfigError(f"{field_name} 必须是 true 或 false")
    return value


def _secret(value: object, field_name: str, *, allow_empty: bool = False) -> str:
    """敏感字段：支持 env:变量名、dpapi:密文或明文（兼容旧配置）。"""
    try:
        return resolve_secret(value, field_name, allow_empty=allow_empty).strip()
    except SecretError as exc:
        raise ConfigError(str(exc)) from exc


def _str_list(value: object, field_name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    if value is None:
        return default
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ConfigError(f"{field_name} 必须是非空字符串数组")
    return tuple(v.strip() for v in value)


def _sha256(value: object, field_name: str) -> str:
    text = _text(value, field_name).lower()
    if len(text) != 64 or any(c not in HEX for c in text):
        raise ConfigError(f"{field_name} 必须是 64 位十六进制（用 python -m poolgate keygen 生成）")
    return text


def _require_unique(values: list[str], field_name: str) -> None:
    seen: set[str] = set()
    for value in values:
        if value in seen:
            raise ConfigError(f"{field_name} 重复：{value}")
        seen.add(value)


def _upstream(raw: object, index: int) -> Upstream:
    where = f"upstreams[{index}]"
    if not isinstance(raw, dict):
        raise ConfigError(f"{where} 必须是对象")
    base_url = _text(raw.get("base_url"), f"{where}.base_url").rstrip("/")
    if not base_url.startswith(("http://", "https://")):
        raise ConfigError(f"{where}.base_url 必须以 http:// 或 https:// 开头：{base_url}")
    protocols = _str_list(raw.get("protocols"), f"{where}.protocols", ("openai",))
    unknown = [p for p in protocols if p not in PROTOCOLS]
    if unknown:
        raise ConfigError(f"{where}.protocols 含未知协议 {unknown}（可选 {list(PROTOCOLS)}）")
    quota = raw.get("quota") or {}
    if not isinstance(quota, dict):
        raise ConfigError(f"{where}.quota 必须是对象")
    quota_kind = _text(quota.get("kind", "none"), f"{where}.quota.kind")
    if quota_kind not in QUOTA_KINDS:
        raise ConfigError(f"{where}.quota.kind 必须是 {list(QUOTA_KINDS)} 之一")
    weight = _number(raw.get("weight", 1.0), f"{where}.weight", minimum=0)
    if weight <= 0:
        raise ConfigError(f"{where}.weight 必须大于 0")
    rates = raw.get("rates") or {}
    if not isinstance(rates, dict):
        raise ConfigError(f"{where}.rates 必须是对象")
    return Upstream(
        name=_text(raw.get("name"), f"{where}.name"),
        base_url=base_url,
        api_key=_secret(raw.get("api_key", ""), f"{where}.api_key", allow_empty=True),
        protocols=protocols,
        weight=weight,
        enabled=_flag(raw.get("enabled"), f"{where}.enabled", True),
        quota_kind=quota_kind,
        health_path=_text(raw.get("health_path", "/healthz"), f"{where}.health_path"),
        models_path=_text(raw.get("models_path", "/v1/models"), f"{where}.models_path"),
        chat_path=_text(raw.get("chat_path", "/v1/chat/completions"), f"{where}.chat_path"),
        messages_path=_text(raw.get("messages_path", "/v1/messages"), f"{where}.messages_path"),
        timeout=_number(raw.get("timeout", 300), f"{where}.timeout", minimum=1),
        probe_timeout=_number(raw.get("probe_timeout", 10), f"{where}.probe_timeout", minimum=1),
        rates=rates,
        inject_stream_usage=_flag(raw.get("inject_stream_usage"), f"{where}.inject_stream_usage", False),
    )


def _client_key(raw: object, index: int) -> ClientKey:
    where = f"keys[{index}]"
    if not isinstance(raw, dict):
        raise ConfigError(f"{where} 必须是对象")
    plain, hashed = raw.get("key"), raw.get("key_sha256")
    if bool(plain) == bool(hashed):
        raise ConfigError(f"{where} 必须且只能提供 key（明文）或 key_sha256（哈希）之一")
    quota = raw.get("quota_credits")
    model_quotas_raw = raw.get("model_quotas") or {}
    if not isinstance(model_quotas_raw, dict):
        raise ConfigError(f"{where}.model_quotas 必须是对象")
    model_quotas = {}
    for name, value in model_quotas_raw.items():
        if not isinstance(name, str) or not name.strip():
            raise ConfigError(f"{where}.model_quotas 的键必须是非空模型名")
        model_quotas[name.strip()] = _number(value, f"{where}.model_quotas[{name}]", minimum=0)
    return ClientKey(
        name=_text(raw.get("name"), f"{where}.name"),
        key=_text(plain, f"{where}.key", allow_empty=True) if plain else "",
        key_sha256=_sha256(hashed, f"{where}.key_sha256") if hashed else "",
        quota_credits=None if quota is None else _number(quota, f"{where}.quota_credits", minimum=0),
        models=_str_list(raw.get("models"), f"{where}.models", ("*",)),
        upstreams=_str_list(raw.get("upstreams"), f"{where}.upstreams", ("*",)),
        enabled=_flag(raw.get("enabled"), f"{where}.enabled", True),
        model_quotas=model_quotas,
        max_concurrency=int(_number(raw.get("max_concurrency", 0), f"{where}.max_concurrency", minimum=0)),
        rate_limit_per_minute=int(_number(raw.get("rate_limit_per_minute", 0),
                                          f"{where}.rate_limit_per_minute", minimum=0)),
    )


def read_raw(source: Path) -> dict:
    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigError(f"找不到配置文件：{source}") from None
    except json.JSONDecodeError as exc:
        raise ConfigError(f"配置文件不是合法 JSON：{exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("配置文件顶层必须是对象")
    return raw


def write_raw(source: Path, raw: dict) -> None:
    """原子写回：写临时文件再替换，避免网关正好在读的时候看到半截文件。"""
    tmp = source.with_suffix(source.suffix + ".tmp")
    tmp.write_text(json.dumps(raw, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, source)


def _admin_digest(admin: dict) -> str:
    """管理口令的 sha256：可以给哈希（token_sha256），也可以给环境变量名或 DPAPI 密文。"""
    given = [name for name in ("token_sha256", "token_env", "token_dpapi") if admin.get(name)]
    if len(given) > 1:
        raise ConfigError(f"admin 的 {given} 只能填一个")
    if not given:
        return ""
    name = given[0]
    value = admin[name]
    if name == "token_sha256":
        return _sha256(value, "admin.token_sha256")
    if name == "token_env":
        env_name = _text(value, "admin.token_env")
        return hash_key(_secret(f"env:{env_name}", "admin.token_env"))
    return hash_key(_secret(value, "admin.token_dpapi"))


def _notify(raw: object) -> NotifyConfig:
    if raw is None:
        return NotifyConfig()
    if not isinstance(raw, dict):
        raise ConfigError("notify 必须是对象")
    webhook = raw.get("webhook") or {}
    feishu = raw.get("feishu") or {}
    email = raw.get("email") or {}
    if not all(isinstance(section, dict) for section in (webhook, feishu, email)):
        raise ConfigError("notify.webhook、notify.feishu 与 notify.email 必须是对象")

    webhook_url = _text(webhook["url"], "notify.webhook.url") if webhook.get("url") else ""
    headers_raw = webhook.get("headers") or {}
    if not isinstance(headers_raw, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in headers_raw.items()):
        raise ConfigError("notify.webhook.headers 必须是 {名称: 值} 的字符串对象")
    feishu_url = _text(feishu["url"], "notify.feishu.url") if feishu.get("url") else ""

    email_host = _text(email["host"], "notify.email.host") if email.get("host") else ""
    email_to = _str_list(email.get("to"), "notify.email.to", ())
    email_from = _text(email.get("from", email.get("username", "")), "notify.email.from",
                       allow_empty=True) if (email.get("from") or email.get("username")) else ""
    if email_host and (not email_to or not email_from):
        raise ConfigError("配置了 notify.email.host 时必须同时填 from 与 to")
    return NotifyConfig(
        min_interval=_number(raw.get("min_interval", 3600), "notify.min_interval", minimum=0),
        webhook_url=webhook_url,
        webhook_headers=dict(headers_raw),
        feishu_url=feishu_url,
        email_host=email_host,
        email_port=int(_number(email.get("port", 25), "notify.email.port", minimum=1)),
        email_username=_text(email.get("username", ""), "notify.email.username", allow_empty=True),
        email_password=_secret(email.get("password", ""), "notify.email.password", allow_empty=True),
        email_from=email_from,
        email_to=email_to,
        email_ssl=_flag(email.get("ssl"), "notify.email.ssl", False),
        email_starttls=_flag(email.get("starttls"), "notify.email.starttls", False),
        timeout=_number(raw.get("timeout", 10), "notify.timeout", minimum=1),
    )


def parse(raw: object, source: Path) -> Config:
    if not isinstance(raw, dict):
        raise ConfigError("配置文件顶层必须是对象")
    listen = raw.get("listen") or {}
    pool = raw.get("pool") or {}
    admin = raw.get("admin") or {}
    limits = raw.get("limits") or {}
    if not all(isinstance(section, dict) for section in (listen, pool, admin, limits)):
        raise ConfigError("listen、pool、admin 与 limits 必须是对象")

    upstreams_raw = raw.get("upstreams")
    if not isinstance(upstreams_raw, list) or not upstreams_raw:
        raise ConfigError("upstreams 必须是非空数组")
    upstreams = tuple(_upstream(item, i) for i, item in enumerate(upstreams_raw))
    _require_unique([u.name for u in upstreams], "upstreams.name")

    keys_raw = raw.get("keys")
    if not isinstance(keys_raw, list) or not keys_raw:
        raise ConfigError("keys 必须是非空数组")
    keys = tuple(_client_key(item, i) for i, item in enumerate(keys_raw))
    _require_unique([k.name for k in keys], "keys.name")
    _require_unique([k.digest for k in keys], "keys 的凭据")

    state_raw = raw.get("state_file")
    state_file = None
    if state_raw not in (None, ""):
        state_file = Path(_text(state_raw, "state_file"))
        if not state_file.is_absolute():
            state_file = (source.parent / state_file).resolve()

    strategy = _text(pool.get("strategy", "quota_first"), "pool.strategy")
    if strategy not in STRATEGIES:
        raise ConfigError(f"pool.strategy 必须是 {list(STRATEGIES)} 之一")
    model_match = _text(pool.get("model_match", "strict"), "pool.model_match")
    if model_match not in MODEL_MATCHES:
        raise ConfigError(f"pool.model_match 必须是 {list(MODEL_MATCHES)} 之一")
    model_namespace = _text(pool.get("model_namespace", "prefix"), "pool.model_namespace")
    if model_namespace not in MODEL_NAMESPACES:
        raise ConfigError(f"pool.model_namespace 必须是 {list(MODEL_NAMESPACES)} 之一")
    attempts = int(_number(pool.get("failover_attempts", 2), "pool.failover_attempts", minimum=1))
    warn_ratio = _number(pool.get("quota_warn_ratio", 0.2), "pool.quota_warn_ratio", minimum=0)
    if warn_ratio > 1:
        raise ConfigError("pool.quota_warn_ratio 必须在 0 到 1 之间（剩余额度占比低于它就告警）")
    pricing = pool.get("pricing") or {}
    if not isinstance(pricing, dict) or not all(isinstance(v, dict) for v in pricing.values()):
        raise ConfigError("pool.pricing 必须是 {模型名: {prompt, completion}} 形式的对象")
    admin_token_sha256 = _admin_digest(admin)
    admin_username = _text(admin.get("username", ""), "admin.username", allow_empty=True)
    admin_password_sha256 = _text(admin.get("password_sha256", ""), "admin.password_sha256", allow_empty=True)
    admin_password_salt = _text(admin.get("password_salt", ""), "admin.password_salt", allow_empty=True)
    checkin_raw = raw.get("checkin") or {}
    if not isinstance(checkin_raw, dict):
        raise ConfigError("checkin 必须是对象")
    checkin_base_url = _text(checkin_raw.get("base_url", "http://127.0.0.1:8765"), "checkin.base_url")
    checkin_enabled = _flag(checkin_raw.get("enabled"), "checkin.enabled", True)
    wb_raw = raw.get("workbuddy") or {}
    if not isinstance(wb_raw, dict):
        raise ConfigError("workbuddy 必须是对象")
    auth_dir = _text(wb_raw.get("auth_dir", ""), "workbuddy.auth_dir", allow_empty=True)
    if auth_dir:
        # 相对路径按配置文件所在目录解析：打包后配置与 EXE 同级，写 "data/workbuddy/auths" 即可
        auth_path = Path(auth_dir)
        if not auth_path.is_absolute():
            auth_dir = str((source.parent / auth_path).resolve())
    workbuddy = WorkBuddyConfig(
        auth_dir=auth_dir,
        login_proxy_port=int(_number(wb_raw.get("login_proxy_port", 8780),
                                     "workbuddy.login_proxy_port", minimum=1)),
        guard_enabled=_flag(wb_raw.get("guard_enabled"), "workbuddy.guard_enabled", True),
        guard_interval=_number(wb_raw.get("guard_interval", 60), "workbuddy.guard_interval", minimum=5),
        probe_interval=_number(wb_raw.get("probe_interval", 900), "workbuddy.probe_interval", minimum=30),
    )

    return Config(
        host=_text(listen.get("host", "127.0.0.1"), "listen.host"),
        port=int(_number(listen.get("port", 8790), "listen.port", minimum=1)),
        state_file=state_file,
        refresh_seconds=_number(pool.get("refresh_seconds", 60), "pool.refresh_seconds", minimum=0),
        models_refresh_seconds=_number(pool.get("models_refresh_seconds", 600), "pool.models_refresh_seconds", minimum=0),
        context_window_override=int(_number(pool.get("context_window_override", 0),
                                                 "pool.context_window_override", minimum=0)),
        strategy=strategy,
        model_match=model_match,
        model_namespace=model_namespace,
        failover_attempts=attempts,
        prefer_native=_flag(pool.get("prefer_native"), "pool.prefer_native", True),
        quota_warn_ratio=warn_ratio,
        upstream_low_credits=_number(pool.get("upstream_low_credits", 0), "pool.upstream_low_credits", minimum=0),
        breaker_threshold=int(_number(pool.get("breaker_threshold", 5), "pool.breaker_threshold", minimum=0)),
        breaker_cooldown=_number(pool.get("breaker_cooldown", 30), "pool.breaker_cooldown", minimum=0),
        max_concurrency=int(_number(limits.get("max_concurrency", 32), "limits.max_concurrency", minimum=0)),
        queue_timeout=_number(limits.get("queue_timeout", 5), "limits.queue_timeout", minimum=0),
        pricing=pricing,
        admin_token_sha256=admin_token_sha256,
        admin_username=admin_username,
        admin_password_sha256=admin_password_sha256,
        admin_password_salt=admin_password_salt,
        checkin_base_url=checkin_base_url,
        checkin_enabled=checkin_enabled,
        workbuddy=workbuddy,
        notify=_notify(raw.get("notify")),
        upstreams=upstreams,
        keys=keys,
        source=source,
    )


def load(path: str | os.PathLike | None = None) -> Config:
    source = Path(path or os.environ.get("POOLGATE_CONFIG") or DEFAULT_PATH)
    if not source.is_file():
        raise ConfigError(f"找不到配置文件：{source}（复制 config.example.json 改名后填写）")
    return parse(read_raw(source), source)
