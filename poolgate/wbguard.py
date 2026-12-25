"""WorkBuddy 账号守护：掉线检测 → 自动刷新 → 必要时引导扫码重登。

背景（2026-12-23 实测，详见 HANDOVER §8.8）：
- WorkBuddy 的 access token 会被上游单方面作废：APISIX 网关直接回 401 HTML 拦截页
  （不带 12153 业务码）。wb2api 把它判成 ErrAuthRejected，连续几次后自动禁用账号。
- wb2api 内部只在「AT 临近到期（72h 窗口）」才刷新。被作废的 token 通常还有二十多天
  才到期，那道闸门永远不触发 → 账号一直躺在 disabled 状态里，表现为
  「随随便便就掉了登录」，而且掉了没人管、只能人工重登。
- refreshToken 是一次性轮换的：同一个 RT 并发或重复发，上游判重放，整条 RT 链作废
  （12153 invalid_grant）。所以这里的刷新必须**单飞**、失败不重试。

本模块的职责（全都发生在网关面板里，不需要用户开 CMD）：
  1) 探测：读 wb2api 的 /status 看禁用位，并按 probe_interval 打一次**只读探活**
     （补丁 0083：查余额、用当前 AT、不碰 refresh token）——账号就算没被标 disabled，
     只要凭证已失效也能发现掉线；
  2) 自愈：RT 还活着时调用 wb2api 的 POST /admin/accounts/{uid}/refresh——
     用它自己的 RefreshToken（单飞 + 12153 兜底 + 落盘），语义与正常刷新完全一致；
  3) 兜底：RT 已作废（12153）时判定「需要重新登录」，并在面板上提供一键扫码重登
     （设备流：申请 state → 本地代理登录页 → 轮询取 token → 写 auths → 复活账号）；
  4) 留痕：每次掉线/自愈/重登都记进时间线，面板上能回看「什么时候掉的、为什么、修了没」。
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from . import loginproxy

# 上游常量：CN → copilot.tencent.com（Origin 为 codebuddy.cn）
UPSTREAM_BASE_CN = "https://copilot.tencent.com"
SITE_ORIGIN_CN = "https://www.codebuddy.cn"
CLIENT_UA = "CLI/2.63.2 CodeBuddy/2.63.2"

# 掉线原因里带这些词，就算鉴权类故障（与 wb2api 的 ErrAuthRejected 口径一致）
AUTH_REASON_MARKERS = ("401", "auth", "session", "12153")

# 自动刷新的最小间隔：RT 是一次性的，刷太勤只会把「偶发失败」升级成「整条链作废」。
DEFAULT_REFRESH_COOLDOWN = 600.0
# 探活节奏：探活会真的打一次上游（只读余额查询），频率要克制。
# 15 分钟一次 = 每天 96 次，只读查询，与 wb2api 自带的每日签到查余额同源同量级。
DEFAULT_PROBE_INTERVAL = 900.0
# 12153 是终态：不做任何自动重试，等人工重登。
TERMINAL_CODE = "session_dead"


def _reason_is_auth(reason: str) -> bool:
    low = (reason or "").lower()
    return any(marker in low for marker in AUTH_REASON_MARKERS)


def _clean_message(text: str, limit: int = 120) -> str:
    """把上游报文收拾成一句人话。

    上游拒绝凭证时回的是 HTML 拦截页（openresty / APISIX 的 401 页），
    原样显示在面板上是一坨标签。这里剥掉标签、压掉空白、截断。
    """
    out = re.sub(r"<[^>]+>", " ", text or "")
    out = re.sub(r"\s+", " ", out).strip()
    if len(out) > limit:
        out = out[:limit] + "…"
    return out


@dataclass
class GuardEvent:
    ts: float
    kind: str
    message: str
    uid: str = ""

    def view(self) -> dict:
        return {"ts": self.ts, "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.ts)),
                "kind": self.kind, "message": self.message, "uid": self.uid}


@dataclass
class LoginState:
    state: str = ""
    auth_url: str = ""
    started_at: float = 0.0
    realm: str = "cn"


class WorkBuddyLogin:
    """WorkBuddy 设备流登录（国内版 cn）的 Python 复刻。

    为什么不直接调 login.exe：打包成单文件 EXE 时要少带一个 7MB 的外部二进制，
    而且登录流程本身只有三个 HTTP 端点，复刻后还能被 selftest 覆盖。

    端点（与 workbuddy2api/cmd/login/main.go 同口径）：
      1) POST /v2/plugin/auth/state?platform=CLI → {state, authUrl}
      2) GET  /v2/plugin/auth/token?state=<state> → 完成后 {accessToken, refreshToken, expiresIn, domain}
      3) GET  /v2/plugin/login/account?state=<state> → {uid, enterpriseId, nickname}
    """

    def __init__(self, realm: str = "cn"):
        self.realm = realm
        if realm == "global":
            self.base = "https://www.workbuddy.ai"
            self.origin = "https://www.workbuddy.ai"
        else:
            self.base = UPSTREAM_BASE_CN
            self.origin = SITE_ORIGIN_CN

    def _headers(self, extra: dict | None = None) -> dict:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Requested-With": "XMLHttpRequest",
            "Origin": self.origin,
            "Referer": self.origin + "/",
            "User-Agent": CLIENT_UA,
        }
        headers.update(extra or {})
        return headers

    def _request(self, method: str, path: str, body: bytes | None = None,
                 headers: dict | None = None) -> dict:
        req = urllib.request.Request(self.base + path, data=body, method=method, headers=self._headers(headers))
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            raw = exc.read()
        except Exception as exc:
            reason = getattr(exc, "reason", None) or exc
            raise LoginError("连不上 WorkBuddy 登录服务（可能是网络或 DNS 不稳）：%s" % reason) from exc
        try:
            payload = json.loads(raw.decode("utf-8", "replace") or "{}")
        except json.JSONDecodeError as exc:
            raise LoginError("上游返回的不是 JSON") from exc
        if not isinstance(payload, dict):
            raise LoginError("上游返回格式异常")
        return payload

    def start(self) -> LoginState:
        """申请一个登录 state，返回带授权链接的登录态。

        网络抖动（本机 DNS 偶发超时）时重试一次：这一步只是申请 state，重试无副作用；
        不重试的话用户点一次「获取扫码登录链接」可能直接就吃到失败提示。
        """
        payload = None
        last_exc: LoginError | None = None
        for attempt in (1, 2):
            try:
                payload = self._request("POST", "/v2/plugin/auth/state?platform=CLI", b"{}")
                break
            except LoginError as exc:
                last_exc = exc
                if attempt == 1:
                    time.sleep(1.0)
        if payload is None:
            raise last_exc or LoginError("申请登录 state 失败")
        if payload.get("code") != 0:
            raise LoginError("申请登录 state 失败：%s" % (payload.get("msg") or payload))
        data = payload.get("data") or {}
        state = str(data.get("state") or "")
        auth_url = str(data.get("authUrl") or "")
        if not state or not auth_url:
            raise LoginError("上游没有返回 state / authUrl")
        return LoginState(state=state, auth_url=auth_url, started_at=time.time(), realm=self.realm)

    def poll(self, state: str) -> dict | None:
        """轮询一次登录结果：None = 还没扫码完成；dict = token 包。"""
        payload = self._request("GET", "/v2/plugin/auth/token?state=" + urllib.parse.quote(state))
        if payload.get("code") != 0:
            return None
        data = payload.get("data") or {}
        token = str(data.get("accessToken") or "")
        if not token:
            return None
        account = self.account(state, token)
        return {
            "access_token": token,
            "refresh_token": str(data.get("refreshToken") or ""),
            "expires_in": int(data.get("expiresIn") or 0),
            "domain": str(data.get("domain") or ""),
            "realm": self.realm,
            "uid": account.get("uid") or "",
            "enterprise_id": account.get("enterpriseId") or "",
            "nickname": account.get("nickname") or "",
        }

    def account(self, state: str, token: str) -> dict:
        """取账号信息（uid / 昵称）。失败不致命：登录本身已经成功。"""
        payload = self._request("GET", "/v2/plugin/login/account?state=" + urllib.parse.quote(state),
                                headers={"Authorization": "Bearer " + token})
        if payload.get("code") != 0:
            return {}
        data = payload.get("data") or {}
        return data if isinstance(data, dict) else {}


class LoginError(Exception):
    """登录流程出错（上游拒绝、返回异常等）。"""


def default_auth_dir(config_dir: Path) -> Path:
    """自动找 wb2api 的 auths 目录。

    两种常见布局都认：
      - <配置目录>/workbuddy/auths        （打包后的目录式 EXE）
      - <配置目录>/../workbuddy2api/auths （现在的开发布局）
    都不存在时返回第一个候选（由调用方创建）。
    """
    config_dir = Path(config_dir)
    candidates = [
        config_dir / "workbuddy" / "auths",
        config_dir.parent / "workbuddy2api" / "auths",
        config_dir.parent / "workbuddy" / "auths",
    ]
    for path in candidates:
        if path.is_dir():
            return path
    return candidates[0]


class WorkBuddyGuard:
    """账号守护：探测 → 自愈 → 必要时引导重登。

    线程安全：check() 可能被后台循环和面板按钮同时调用，刷新动作有单飞保护。
    """

    def __init__(self, base_url: str, api_key: str, auth_dir: Path, *,
                 realm: str = "cn", login_proxy_port: int = 8780,
                 refresh_cooldown: float = DEFAULT_REFRESH_COOLDOWN,
                 probe_interval: float = DEFAULT_PROBE_INTERVAL,
                 data_dir: Path | None = None):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.auth_dir = Path(auth_dir)
        self.realm = realm
        self.login_proxy_port = login_proxy_port
        self.refresh_cooldown = refresh_cooldown
        self.probe_interval = probe_interval
        self.data_dir = Path(data_dir) if data_dir else self.auth_dir.parent
        self._lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._login_lock = threading.Lock()
        self._last_refresh_attempt = 0.0
        self._last_probe_ts = 0.0
        self._probed_once = False
        # 探活结果按 uid 留存：check() 每轮都会重建账号行，结果不能挂在行上，
        # 否则下一轮就把上一轮的探活结论冲没了（面板回到「未探测」）。
        self._probe_results: dict[str, dict] = {}
        # 探活节奏：正常按 probe_interval；一旦出现鉴权类失败就改成快速复探，
        # 好尽快拿到第二次确认（RT 是一次性的，不能凭一次失败就动它）。
        self._probe_delay = probe_interval
        self._probe_fast_delay = 60.0
        self._events: list[GuardEvent] = []
        self._login: LoginState | None = None
        self._proxy = None
        self._proxy_port = 0
        self._login_client = WorkBuddyLogin(realm)
        self._state = "unknown"
        self._reason = ""
        self._last_ok_ts = 0.0
        self._last_check_ts = 0.0
        self._accounts: list[dict] = []

    # ---------- 基础工具 ----------

    def _log(self, kind: str, message: str, uid: str = "") -> None:
        event = GuardEvent(ts=time.time(), kind=kind, message=message, uid=uid)
        with self._lock:
            self._events.append(event)
            del self._events[:-200]  # 只留最近 200 条，别把内存和 state.json 撑大

    def events(self) -> list[dict]:
        with self._lock:
            return [e.view() for e in reversed(self._events)]

    def _api(self, method: str, path: str, body: bytes | None = None,
             timeout: float = 20.0) -> tuple[int, object]:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = "Bearer " + self.api_key
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base_url + path, data=body, method=method, headers=headers)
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
            return status, {"raw": raw.decode("utf-8", "replace")[:400]}

    def _proxy_ready(self) -> int:
        """确保登录页本地代理在跑，返回实际端口。"""
        if self._proxy is not None:
            return self._proxy_port
        self._proxy, self._proxy_port = loginproxy.start(self.login_proxy_port)
        return self._proxy_port

    # ---------- 探测 ----------

    def accounts(self) -> list[dict]:
        return list(self._accounts)

    def check(self) -> dict:
        """探测一次账号状态，必要时触发自愈。返回状态快照。"""
        self._last_check_ts = time.time()
        status, payload = self._api("GET", "/status")
        if status == 0:
            self._state = "unknown"
            self._reason = "wb2api 不可达：%s" % (payload.get("error") if isinstance(payload, dict) else payload)
            return self.status()
        if status >= 400:
            self._state = "unknown"
            self._reason = "wb2api /status 返回 %d" % status
            return self.status()
        rows = []
        raw_accounts = payload.get("accounts") if isinstance(payload, dict) else None
        for row in raw_accounts or []:
            if not isinstance(row, dict):
                continue
            rows.append({
                "uid": str(row.get("uid") or ""),
                "label": str(row.get("nickname") or row.get("uid") or ""),
                "credits": row.get("credits"),
                "disabled": bool(row.get("disabled")),
                "manual_disabled": bool(row.get("manual_disabled")),
                "disabled_reason": str(row.get("disabled_reason") or row.get("reason") or ""),
                "cooling": bool(row.get("cooling")),
                "consecutive_fails": row.get("consecutive_fails") or 0,
                "last_success": str(row.get("last_success") or ""),
                "probe_ok": None,
                "probe_code": "",
                "probe_message": "",
                "probe_auth_failed": False,
                "probe_auth_streak": 0,
                "probed_at": 0.0,
            })
        # 账号从池里消失后，它的探活缓存也要跟着清掉，否则 _probe_results 只增不减
        live = {row["uid"] for row in rows if row["uid"]}
        for uid in list(self._probe_results):
            if uid not in live:
                self._probe_results.pop(uid, None)
        for row in rows:
            cached = self._probe_results.get(row["uid"])
            if cached:
                row.update(cached)
        self._accounts = rows
        if not rows:
            # 一个账号都没有：这不是「在线」，是还没登录（面板应提示去扫码）
            if self._state != "no_account":
                self._log("no_account", "还没有 WorkBuddy 账号，需要扫码登录")
            self._state = "no_account"
            self._reason = ""
            return self.status()
        self._run_probes(rows)
        broken = []
        for row in rows:
            if row["manual_disabled"]:
                continue
            if row["probe_auth_failed"] and row["probe_auth_streak"] >= 2:
                broken.append((row, row["probe_message"] or "凭证失效（探活被拒）"))
            elif row["disabled"] and _reason_is_auth(row["disabled_reason"]):
                broken.append((row, row["disabled_reason"]))
        if not broken:
            if self._state in ("offline", "relogin_required", "no_account"):
                self._log("recovered", "账号恢复正常")
            self._state = "online"
            self._reason = ""
            self._last_ok_ts = time.time()
            return self.status()
        target, reason = broken[0]
        self._reason = reason
        if self._state != "offline":
            self._log("offline", "WorkBuddy 账号掉线：%s（%s）" % (target["label"], self._reason), target["uid"])
        self._state = "offline"
        self._try_refresh(target)
        return self.status()

    def _probe(self, uid: str) -> dict:
        """探活：用当前 access token 发一次**只读**余额查询（不碰 refresh token）。

        端点是 wb2api 的补丁 0083。返回值语义：
          ok=True            凭证有效（顺带回填真实余额）
          auth_failed=True  凭证失效（401 族）→ 账号真的掉了，需要自愈
          其余失败           上游抖动（5xx/429/超时）→ 不判账号死亡

        老版本 wb2api 没有这个路由（返回纯文本 404）→ code=probe_unavailable，
        守护退回「只看 disabled 位」的旧逻辑，不会误判账号死亡、也不会误触发刷新。
        """
        # 探活背后是 wb2api 真打一次上游（DNS 慢时要好几秒），20 秒不够会误报成「探活失败」
        status, payload = self._api("POST", "/admin/accounts/%s/probe" % urllib.parse.quote(uid), b"",
                                    timeout=45.0)
        if status == 200 and isinstance(payload, dict) and payload.get("ok"):
            return {"ok": True, "auth_failed": False, "code": "", "message": "",
                    "credits": payload.get("credits")}
        if status == 502 and isinstance(payload, dict):
            return {"ok": False, "auth_failed": bool(payload.get("auth_failed")),
                    "code": str(payload.get("code") or "probe_failed"),
                    "message": _clean_message(str(payload.get("message") or "")), "credits": None}
        if status == 404:
            return {"ok": False, "auth_failed": False, "code": "probe_unavailable",
                    "message": "探活端点不可用或账号不在池里", "credits": None}
        return {"ok": False, "auth_failed": False, "code": "probe_unavailable",
                "message": "探活失败（HTTP %s）" % status, "credits": None}

    def _run_probes(self, rows: list[dict]) -> None:
        """按节奏对每个账号打一次只读探活。

        探活是**真打上游**的动作，频率要克制：默认 15 分钟一次（probe_interval），
        手动停用的账号跳过。失败分两类处理：
          - 凭证失效（401 族）→ 记事件，随后走刷新自愈；
          - 上游抖动 / 端点不可用 → 只记事件，不判账号死亡。
        """
        now = time.time()
        if self._probed_once and now - self._last_probe_ts < self._probe_delay:
            return
        targets = [r for r in rows if r["uid"] and not r["manual_disabled"]]
        if not targets:
            return
        self._last_probe_ts = now
        self._probed_once = True
        saw_auth_fail = False
        for row in targets:
            result = self._probe(row["uid"])
            row["probe_ok"] = bool(result["ok"])
            row["probe_code"] = result.get("code") or ""
            row["probe_message"] = _clean_message(result.get("message") or "")
            row["probe_auth_failed"] = bool(result.get("auth_failed"))
            row["probed_at"] = now
            # 连败计数：只有「鉴权类失败」才累计。传输层故障（DNS/超时）说明不了
            # 凭证死活，清零——否则一次网络抖动会被当成账号变坏。
            if result["ok"]:
                row["probe_auth_streak"] = 0
            elif row["probe_auth_failed"]:
                row["probe_auth_streak"] = int(row.get("probe_auth_streak") or 0) + 1
            else:
                row["probe_auth_streak"] = 0
            self._probe_results[row["uid"]] = {
                "probe_ok": row["probe_ok"],
                "probe_code": row["probe_code"],
                "probe_message": row["probe_message"],
                "probe_auth_failed": row["probe_auth_failed"],
                "probe_auth_streak": row["probe_auth_streak"],
                "probed_at": row["probed_at"],
            }
            if result["ok"]:
                if result.get("credits") is not None:
                    row["credits"] = result.get("credits")
                continue
            if row["probe_auth_failed"]:
                saw_auth_fail = True
                self._log("probe_auth_failed", "探活失败（凭证失效）：%s" % (row["probe_message"] or ""), row["uid"])
            elif row["probe_code"] != "probe_unavailable":
                self._log("probe_failed", "探活失败：%s" % (row["probe_message"] or ""), row["uid"])
        # 出现鉴权类失败就快速复探（默认 60s 后），尽快拿到第二次确认：
        # RT 是一次性的，凭一次 401 就去刷新有可能把「偶发网关拦截」升级成「链作废」。
        self._probe_delay = self._probe_fast_delay if saw_auth_fail else self.probe_interval

    def _mark_recovered(self, uid: str) -> None:
        """刷新/重登成功后，把该账号的探活失败缓存清成「未探测」。

        不清的话，下一轮 check() 读到的还是上一轮缓存的「探活失败 ×2」，
        会把刚救活的账号又判成掉线（且被刷新冷却拦着救不回来，面板来回跳）。
        同时把 _last_probe_ts 归零，让下一轮立刻补一次探活确认，不用干等 15 分钟。
        """
        if uid:
            self._probe_results.pop(uid, None)
            for row in self._accounts:
                if row.get("uid") == uid:
                    row.update({"probe_ok": None, "probe_code": "", "probe_message": "",
                                "probe_auth_failed": False, "probe_auth_streak": 0,
                                "probed_at": 0.0})
        self._probe_delay = self.probe_interval
        self._last_probe_ts = 0.0

    # ---------- 自愈 ----------

    def _try_refresh(self, account: dict) -> None:
        """掉线后尝试一次自动刷新。RT 已作废（12153）时判定需要人工重登。"""
        uid = account.get("uid") or ""
        if not uid:
            return
        with self._refresh_lock:
            now = time.time()
            if now - self._last_refresh_attempt < self.refresh_cooldown:
                return
            self._last_refresh_attempt = now
            self._log("refresh", "尝试自动刷新 token（%s）" % (account.get("label") or uid), uid)
            status, payload = self._api("POST", "/admin/accounts/%s/refresh" % urllib.parse.quote(uid), b"")
        if status == 200:
            self._state = "online"
            self._reason = ""
            self._last_ok_ts = time.time()
            self._mark_recovered(uid)
            self._log("recovered", "自动刷新成功，账号已恢复", uid)
            return
        code = ""
        message = ""
        relogin = False
        if isinstance(payload, dict):
            code = str(payload.get("code") or "")
            message = str(payload.get("message") or "")
            relogin = bool(payload.get("relogin_required"))
        if relogin or code == TERMINAL_CODE:
            self._state = "relogin_required"
            self._reason = message or "refresh token 已被上游作废（12153），需要重新扫码登录"
            self._log("relogin_required", self._reason, uid)
            return
        self._state = "offline"
        detail = message or ("HTTP %d" % status)
        self._log("refresh_failed", "自动刷新失败：%s" % detail, uid)

    def refresh(self, uid: str = "") -> dict:
        """手动触发一次刷新（面板按钮）。忽略冷却时间。"""
        if not uid:
            accounts = [a for a in self._accounts if a["uid"]]
            uid = accounts[0]["uid"] if accounts else ""
        if not uid:
            return {"ok": False, "message": "没有可刷新的账号"}
        with self._refresh_lock:
            self._last_refresh_attempt = time.time()
            status, payload = self._api("POST", "/admin/accounts/%s/refresh" % urllib.parse.quote(uid), b"")
        if status == 200:
            self._state = "online"
            self._reason = ""
            self._last_ok_ts = time.time()
            self._mark_recovered(uid)
            self._log("recovered", "手动刷新成功，账号已恢复", uid)
            return {"ok": True, "uid": uid, "message": "刷新成功"}
        relogin = isinstance(payload, dict) and bool(payload.get("relogin_required"))
        message = ""
        if isinstance(payload, dict):
            message = str(payload.get("message") or "")
        if relogin:
            self._state = "relogin_required"
            self._reason = message or "refresh token 已被上游作废（12153），需要重新扫码登录"
            self._log("relogin_required", self._reason, uid)
            return {"ok": False, "relogin_required": True, "uid": uid, "message": self._reason}
        self._log("refresh_failed", "手动刷新失败：%s" % (message or ("HTTP %d" % status)), uid)
        return {"ok": False, "uid": uid, "message": message or ("HTTP %d" % status)}

    # ---------- 扫码重登 ----------

    def login_url(self) -> str:
        """给用户点开的本地登录页地址（走本地代理，静态资源才拉得到）。"""
        port = self._proxy_ready()
        if self._login and self._login.state:
            parsed = urllib.parse.urlsplit(self._login.auth_url)
            query = urllib.parse.parse_qsl(parsed.query)
            state = self._login.state
            return "http://127.0.0.1:%d/login/?platform=CLI&state=%s" % (port, urllib.parse.quote(state))
        return ""

    def start_login(self) -> dict:
        """发起一次扫码登录：拿 state + 本地登录页地址。"""
        with self._login_lock:            # 连点两次只生成一个 state，别把旧 state 冲掉
            try:
                self._login = self._login_client.start()
            except LoginError as exc:
                self._log("login_failed", "发起登录失败：%s" % exc)
                return {"ok": False, "message": str(exc)}
            self._log("login_started", "已生成扫码登录链接")
            return {"ok": True, "login_url": self.login_url(), "state": self._login.state,
                    "expires_hint": "在弹出的登录页用手机微信扫码确认；扫完会自动检测并恢复"}

    def poll_login(self) -> dict:
        """轮询登录结果：成功则写 auth 文件并让 wb2api 复活账号。"""
        if not self._login or not self._login.state:
            return {"ok": False, "status": "idle", "message": "还没有发起登录"}
        try:
            result = self._login_client.poll(self._login.state)
        except LoginError as exc:
            return {"ok": False, "status": "error", "message": str(exc)}
        if result is None:
            return {"ok": False, "status": "pending", "message": "还没扫码完成，请在手机上确认"}
        uid = str(result.get("uid") or "")
        if not uid:
            return {"ok": False, "status": "error", "message": "没拿到 uid，登录可能没完成"}
        try:
            path = self._write_auth(result)
        except OSError as exc:
            return {"ok": False, "status": "error", "message": "写账号文件失败：%s" % exc}
        # 让 wb2api 立刻收下新账号：它每 5 秒扫一次 auths 目录；另外把旧的
        # 「鉴权失败禁用」清掉，避免新号刚上线又被历史状态压住。
        self._api("POST", "/admin/accounts/%s/revive" % urllib.parse.quote(uid), b"")
        self._login = None
        self._state = "online"
        self._reason = ""
        self._last_ok_ts = time.time()
        self._mark_recovered(uid)
        self._log("relogin_done", "重新登录成功，账号已恢复", uid)
        return {"ok": True, "status": "done", "uid": uid, "label": result.get("nickname") or uid,
                "path": str(path), "message": "登录成功，账号已恢复"}

    def _write_auth(self, result: dict) -> Path:
        """把登录结果写成 wb2api 认的嵌套形 auth 文件（原子写）。"""
        uid = str(result.get("uid") or "")
        doc = {
            "account": {
                "uid": uid,
                "enterpriseId": result.get("enterprise_id") or "",
                "nickname": result.get("nickname") or "",
            },
            "auth": {
                "accessToken": result.get("access_token") or "",
                "refreshToken": result.get("refresh_token") or "",
                "expiresAt": int(time.time()) + int(result.get("expires_in") or 0),
                "domain": result.get("domain") or "",
                "realm": result.get("realm") or self.realm,
            },
        }
        self.auth_dir.mkdir(parents=True, exist_ok=True)
        path = self.auth_dir / ("workbuddy-%s.json" % uid)
        fd, tmp = tempfile.mkstemp(prefix=".workbuddy-auth-", dir=str(self.auth_dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(doc, fh, ensure_ascii=False, indent=1)
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return path

    # ---------- 面板快照 ----------

    def status(self) -> dict:
        accounts = list(self._accounts)
        total = len(accounts)
        healthy = sum(1 for a in accounts if not a["disabled"] and not a["manual_disabled"])
        # 先拿 login_url：它会确保本地登录代理已启动，_proxy_port 才是真实端口
        # （原先把 _proxy_port 写在 login_url() 之前，首次打开面板总显示「0 端口」）。
        login_url = self.login_url()
        return {
            "state": self._state,
            "reason": self._reason,
            "reason_text": {
                "unknown": "还没探测",
                "online": "账号在线",
                "no_account": "还没有 WorkBuddy 账号，请扫码登录",
                "offline": "账号掉线，正在尝试自愈",
                "relogin_required": "需要重新扫码登录",
            }.get(self._state, self._state),
            "accounts_total": total,
            "accounts_healthy": healthy,
            "accounts": accounts,
            "last_ok_ts": self._last_ok_ts,
            "last_check_ts": self._last_check_ts,
            "refresh_cooldown": self.refresh_cooldown,
            "probe_interval": self.probe_interval,
            "login_proxy_port": self._proxy_port,
            "login_url": login_url,
            "events": self.events()[:40],
        }