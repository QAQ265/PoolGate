"""端到端自测：起三个假上游 + 三个网关进程，逐项验证统一 key、合并额度、协议互转、
额度精细化、选路、失败转移、流式与刷新。

运行：python selftest.py
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# 不写 .pyc 字节码缓存：火绒等杀软会把含 RSA 公钥/自定义 base64 字母表的模块的
# 编译缓存判成 Backdoor/Meterpreter 而隔离掉（源码本身是干净的）。
sys.dont_write_bytecode = True

from fake_upstream import start_fake
from poolgate.config import ConfigError, NotifyConfig, parse
from poolgate.keys import hash_key
from poolgate.notify import Notifier
from poolgate.secret import protect, unprotect

ROOT = Path(__file__).resolve().parent
MAIN_KEY = "pg-test-main"
LIMITED_KEY = "pg-test-limited"
TRAE_ONLY_KEY = "pg-test-trae-only"
MODEL_LIMITED_KEY = "pg-test-model-limited"
WARN_KEY = "pg-test-warn"
HASHED_KEY = "pg-test-hashed"
BURST_KEY = "pg-test-burst"
SINGLE_KEY = "pg-test-single"
ADMIN_TOKEN = "pg-admin-test-token"
TRAE_UPSTREAM_KEY = "trae-upstream-key"
WB_UPSTREAM_KEY = "wb-upstream-key"
ANTH_UPSTREAM_KEY = "anth-upstream-key"

KEYS = [
    {"name": "main", "key": MAIN_KEY},
    {"name": "limited", "key": LIMITED_KEY, "quota_credits": 0.5},
    {"name": "trae-only", "key": TRAE_ONLY_KEY, "upstreams": ["trae"]},
    {"name": "model-limited", "key": MODEL_LIMITED_KEY, "model_quotas": {"shared-model": 0.5}},
    {"name": "warn", "key": WARN_KEY, "quota_credits": 1.0},
    {"name": "hashed", "key_sha256": hash_key(HASHED_KEY)},
]

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: object = "") -> None:
    RESULTS.append((name, bool(ok), str(detail)))
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else f"   —— {detail}"))


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def call_full(base: str, method: str, path: str, *, key: str | None = None,
              body: object = None) -> tuple[int, bytes, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(base + path, data=data, method=method)
    request.add_header("Content-Type", "application/json")
    if key:
        request.add_header("Authorization", f"Bearer {key}")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, response.read(), {k.lower(): v for k, v in response.headers.items()}
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), {k.lower(): v for k, v in exc.headers.items()}


def call(base: str, method: str, path: str, *, key: str | None = None,
         body: object = None) -> tuple[int, bytes]:
    status, raw, _headers = call_full(base, method, path, key=key, body=body)
    return status, raw


def jcall(base: str, path: str, *, key: str | None = None, body: object = None,
          method: str = "POST") -> tuple[int, dict]:
    status, raw = call(base, method, path, key=key, body=body)
    try:
        return status, json.loads(raw)
    except json.JSONDecodeError:
        return status, {"_raw": raw.decode("utf-8", "replace")}


def parse_sse(text: str) -> list[tuple[str | None, str]]:
    events = []
    for block in text.split("\n\n"):
        name, data = None, []
        for line in block.splitlines():
            if line.startswith("event:"):
                name = line[6:].strip()
            elif line.startswith("data:"):
                data.append(line[5:].strip())
        if data:
            events.append((name, "\n".join(data)))
    return events


def control(server, **patch) -> None:
    status, _ = jcall(f"http://127.0.0.1:{server.server_address[1]}", "/__ctl", body=patch)
    assert status == 200, status


def last_request(server) -> dict:
    status, body = jcall(f"http://127.0.0.1:{server.server_address[1]}", "/__last", method="GET")
    assert status == 200, status
    return body.get("last_request") or {}


def key_used(base: str, key: str) -> float:
    status, body = jcall(base, "/v1/quota", key=key, method="GET")
    assert status == 200, (status, body)
    return body["key"]["used_credits"]


def wait_delta(base: str, key: str, before: float, expected: float, timeout: float = 3.0) -> float:
    """等账本追上预期值。流式请求的记账发生在最后一个字节发出之后，客户端可能读到 EOF 时它还没落账。"""
    deadline = time.time() + timeout
    delta = key_used(base, key) - before
    while abs(delta - expected) > 1e-6 and time.time() < deadline:
        time.sleep(0.05)
        delta = key_used(base, key) - before
    return delta


def wait_ready(base: str, proc: subprocess.Popen, timeout: float = 30.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        try:
            if call(base, "GET", "/healthz")[0] == 200:
                return True
        except OSError:
            pass
        time.sleep(0.2)
    return False


def build_config(gate_port: int, ports: dict, state_file: str, pool: dict, *,
                 keys: list | None = None, limits: dict | None = None) -> dict:
    config = {
        "listen": {"host": "127.0.0.1", "port": gate_port},
        "state_file": state_file,
        "admin": {"token_sha256": hash_key(ADMIN_TOKEN)},
        "pool": pool,
        "keys": KEYS if keys is None else keys,
        "upstreams": [
            {"name": "trae", "base_url": f"http://127.0.0.1:{ports['trae']}", "api_key": TRAE_UPSTREAM_KEY,
             "protocols": ["openai", "anthropic"], "quota": {"kind": "trae"}, "health_path": "/ping",
             "rates": {"default": {"prompt": 0.1, "completion": 0.2}}},
            {"name": "workbuddy", "base_url": f"http://127.0.0.1:{ports['workbuddy']}", "api_key": WB_UPSTREAM_KEY,
             "protocols": ["openai"], "quota": {"kind": "workbuddy"}},
            {"name": "anth", "base_url": f"http://127.0.0.1:{ports['anth']}", "api_key": ANTH_UPSTREAM_KEY,
             "protocols": ["anthropic"], "quota": {"kind": "none"}},
        ],
    }
    if limits is not None:
        config["limits"] = limits
    return config


def start_gateway(workdir: Path, name: str, config: dict, *, extra_env: dict | None = None):
    config_path = workdir / f"{name}.json"
    config_path.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
    log_path = workdir / f"{name}.log"
    log = open(log_path, "wb")
    env = dict(os.environ, POOLGATE_CONFIG=str(config_path), PYTHONUTF8="1",
               PYTHONDONTWRITEBYTECODE="1")
    env.update(extra_env or {})
    proc = subprocess.Popen([sys.executable, "-B", "-m", "poolgate"], cwd=str(ROOT), env=env,
                            stdout=log, stderr=subprocess.STDOUT)
    return proc, f"http://127.0.0.1:{config['listen']['port']}", log_path, log


def stop_gateway(proc: subprocess.Popen, log) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
    log.close()


def check_pool_and_routing(base: str, trae, wb, anth) -> None:
    # ── 鉴权 ──
    status, body = jcall(base, "/v1/chat/completions", body={"model": "shared-model"})
    check("没有 key 被拒", status == 401, (status, body))
    status, body = jcall(base, "/v1/chat/completions", key="wrong-key", body={"model": "shared-model"})
    check("错误的 key 被拒", status == 401, (status, body))
    status, body = jcall(base, "/healthz", method="GET")
    check("探活不需要 key", status == 200 and body.get("ok") is True, (status, body))

    # ── 模型分家 ──
    status, body = jcall(base, "/v1/models", key=MAIN_KEY, method="GET")
    ids = sorted(m.get("id") for m in body.get("data", []))
    check("模型列表按上游分家（同名模型不再去重）",
          ids == ["anth/anth-model", "anth/shared-model", "trae/shared-model", "trae/trae-model",
                  "workbuddy/shared-model", "workbuddy/wb-model"], ids)
    owners = {m["id"]: m.get("owned_by") for m in body.get("data", [])}
    bare = {m["id"]: m.get("upstream_model") for m in body.get("data", [])}
    check("模型带来源标记与上游裸名",
          owners.get("trae/trae-model") == "trae" and owners.get("workbuddy/wb-model") == "workbuddy"
          and owners.get("anth/anth-model") == "anth"
          and bare.get("trae/trae-model") == "trae-model", owners)
    names = {m["id"]: str(m.get("name") or "") for m in body.get("data", [])}
    check("模型名称后带来源（Trae / WorkBuddy）",
          names.get("trae/trae-model", "").endswith("（Trae）")
          and names.get("workbuddy/wb-model", "").endswith("（WorkBuddy）") , names)
    check("模型上下文长度统一为 100 万（配置 context_window_override）",
          bool(body.get("data")) and all(m.get("context_window") == 1000000
                                         and m.get("context_length") == 1000000
                                         and m.get("max_input_tokens") == 1000000
                                         for m in body.get("data", [])),
          [(m["id"], m.get("context_window"), m.get("context_length")) for m in body.get("data", [])])
    check("模型条目带 source / source_label",
          all(m.get("source") in ("trae", "workbuddy", "anth") and m.get("source_label")
              for m in body.get("data", [])),
          [(m["id"], m.get("source"), m.get("source_label")) for m in body.get("data", [])][:3])

    status, probe_body = jcall(base, "/admin/models/probe", key=ADMIN_TOKEN, body={})
    probe_map = {r["id"]: r for r in (probe_body.get("results") or []) if isinstance(r, dict)}
    check("模型连通性检测：逐个模型发最小请求并返回结果",
          status == 200 and probe_map.get("trae/trae-model", {}).get("ok") is True
          and probe_map.get("workbuddy/wb-model", {}).get("ok") is True,
          (status, probe_body.get("ok"), probe_body.get("total"), list(probe_map.items())[:2]))
    check("模型连通性检测：非 OpenAI 协议的上游会明确跳过",
          probe_map.get("anth/anth-model", {}).get("ok") is False
          and "跳过" in str(probe_map.get("anth/anth-model", {}).get("error")),
          probe_map.get("anth/anth-model"))

    # ── 上游列表暂时为空时保留上次结果（账号被限流等）──
    control(trae, models=[])
    time.sleep(0.3)
    status, body = jcall(base, "/admin/models", key=ADMIN_TOKEN, method="GET")
    stale_models = {m["id"]: m for m in body.get("models", [])}
    check("上游模型列表为空时保留上次结果并标记为过期",
          status == 200 and "trae/shared-model" in stale_models
          and stale_models["trae/shared-model"].get("stale") is True
          and "trae" in body.get("stale_upstreams", []),
          (status, body.get("stale_upstreams"), stale_models.get("trae/shared-model")))
    control(trae, models=["trae-model", "shared-model"])
    time.sleep(0.3)
    status, body = jcall(base, "/admin/models", key=ADMIN_TOKEN, method="GET")
    fresh_models = {m["id"]: m for m in body.get("models", [])}
    check("上游恢复后模型列表回到最新",
          status == 200 and fresh_models.get("trae/shared-model", {}).get("stale") is None,
          fresh_models.get("trae/shared-model"))

    # ── 额度池合并 ──
    status, body = jcall(base, "/v1/quota", key=MAIN_KEY, method="GET")
    check("池总额度 = 各上游之和", status == 200 and abs(body.get("total_credits", -1) - 400.0) < 1e-6, body)
    rows = {r["name"]: r for r in body.get("upstreams", [])}
    check("上游剩余额度分列可见",
          rows.get("trae", {}).get("remaining_credits") == 100.0
          and rows.get("workbuddy", {}).get("remaining_credits") == 300.0, rows)
    check("可用账号数来自上游",
          rows.get("trae", {}).get("accounts_usable") == 2
          and rows.get("workbuddy", {}).get("accounts_usable") == 1, rows)
    check("没配额度探测的上游单独列出", body.get("unmeasured_upstreams") == ["anth"], body)
    check("key 账本初始为空", body.get("key", {}).get("used_credits") == 0.0, body.get("key"))

    # ── 选路 + 记账 ──
    before = key_used(base, MAIN_KEY)
    status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={"model": "shared-model"})
    check("quota_first 选剩余额度多的上游", status == 200 and body.get("upstream") == "workbuddy", (status, body))
    delta = wait_delta(base, MAIN_KEY, before, 0.5)
    check("上游自带 credit 时按它记账", abs(delta - 0.5) < 1e-6, delta)

    # ── key 的上游白名单 ──
    before = key_used(base, TRAE_ONLY_KEY)
    status, body = jcall(base, "/v1/chat/completions", key=TRAE_ONLY_KEY, body={"model": "shared-model"})
    check("key 的上游白名单生效", status == 200 and body.get("upstream") == "trae", (status, body))
    delta = wait_delta(base, TRAE_ONLY_KEY, before, 0.002)
    check("上游自己的 rates 优先于池价目表", abs(delta - 0.002) < 1e-9, delta)
    status, body = jcall(base, "/v1/chat/completions", key=TRAE_ONLY_KEY, body={"model": "wb-model"})
    check("白名单外的上游不可达", status == 503 and body.get("error", {}).get("code") == "no_upstream", (status, body))

    # ── 打空的上游不再接单 ──
    control(trae, credits=0.0)
    status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={"model": "trae-model"})
    check("额度为 0 的上游不再接单", status == 503 and body.get("error", {}).get("code") == "no_upstream",
          (status, body))
    status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={"model": "shared-model"})
    check("请求落到还有额度的池", status == 200 and body.get("upstream") == "workbuddy", (status, body))
    control(trae, credits=100.0)

    # ── 未知模型 / 全部失败 ──
    status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={"model": "nope"})
    check("模型不存在时明确报错", status == 503 and body.get("error", {}).get("code") == "no_upstream", (status, body))
    control(trae, fail=True)
    control(wb, fail=True)
    status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={"model": "shared-model"})
    check("全部上游失败时透传最后一次错误", status == 503 and "no healthy account" in json.dumps(body), (status, body))
    control(trae, fail=False)
    control(wb, fail=False)

    # ── 失败转移 ──
    control(wb, fail=True)
    status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={"model": "shared-model"})
    check("上游 503 时自动换到另一个池", status == 200 and body.get("upstream") == "trae", (status, body))
    control(wb, fail=False)


def check_translation(base: str, trae, wb, anth) -> None:
    anthropic_tools = [{"name": "get_weather", "description": "查天气",
                        "input_schema": {"type": "object", "properties": {"city": {"type": "string"}}}}]

    # ── Anthropic 客户端 → OpenAI 上游（非流式）──
    before = key_used(base, MAIN_KEY)
    status, body = jcall(base, "/v1/messages", key=MAIN_KEY, body={
        "model": "wb-model", "max_tokens": 64, "system": "你是助手", "stop_sequences": ["STOP"],
        "tools": anthropic_tools, "tool_choice": {"type": "auto"},
        "messages": [{"role": "user", "content": "上海天气"}]})
    check("Anthropic 客户端能用只有 OpenAI 的上游",
          status == 200 and body.get("type") == "message" and body.get("stop_reason") == "end_turn"
          and body["content"][0]["text"] == "hi from workbuddy"
          and body["usage"] == {"input_tokens": 10, "output_tokens": 5}, (status, body))
    sent = last_request(wb)
    check("请求被转成 OpenAI 形状",
          sent["messages"][0] == {"role": "system", "content": "你是助手"}
          and sent["messages"][1] == {"role": "user", "content": "上海天气"}
          and sent.get("max_tokens") == 64 and sent.get("stop") == ["STOP"]
          and sent["tools"][0]["function"]["name"] == "get_weather"
          and sent["tools"][0]["function"]["parameters"]["properties"]["city"]["type"] == "string"
          and sent.get("tool_choice") == "auto", sent)
    delta = wait_delta(base, MAIN_KEY, before, 0.5)
    check("转换后的用量仍按上游 credit 记账", abs(delta - 0.5) < 1e-6, delta)

    # ── 工具调用往返 ──
    control(wb, mode="tool")
    status, body = jcall(base, "/v1/messages", key=MAIN_KEY, body={
        "model": "wb-model", "max_tokens": 64, "tools": anthropic_tools,
        "messages": [
            {"role": "user", "content": "上海天气"},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_1", "name": "get_weather",
                                               "input": {"city": "Shanghai"}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "晴"}]},
        ]})
    sent = last_request(wb)
    assistant = sent["messages"][1]
    tool_message = sent["messages"][2]
    check("工具调用历史转成 OpenAI 的 tool_calls / tool 消息",
          assistant["role"] == "assistant" and assistant["content"] is None
          and assistant["tool_calls"][0]["id"] == "toolu_1"
          and assistant["tool_calls"][0]["function"]["name"] == "get_weather"
          and json.loads(assistant["tool_calls"][0]["function"]["arguments"]) == {"city": "Shanghai"}
          and tool_message == {"role": "tool", "tool_call_id": "toolu_1", "content": "晴"}, sent)
    check("上游的 tool_calls 转回 Anthropic 的 tool_use 块",
          status == 200 and body.get("stop_reason") == "tool_use"
          and body["content"][0] == {"type": "tool_use", "id": "call_fake", "name": "get_weather",
                                     "input": {"city": "Shanghai"}}, (status, body))

    # ── Anthropic 客户端 → OpenAI 上游（流式）──
    control(wb, mode="text")
    status, raw = call(base, "POST", "/v1/messages", key=MAIN_KEY,
                       body={"model": "wb-model", "max_tokens": 32, "stream": True,
                             "messages": [{"role": "user", "content": "hi"}]})
    events = parse_sse(raw.decode("utf-8", "replace"))
    names = [name for name, _ in events]
    deltas = [json.loads(data)["delta"]["text"] for name, data in events
              if name == "content_block_delta" and json.loads(data)["delta"]["type"] == "text_delta"]
    check("OpenAI 增量块转成 Anthropic 事件序列",
          status == 200 and names[0] == "message_start" and "content_block_start" in names
          and "content_block_stop" in names and "message_delta" in names and names[-1] == "message_stop"
          and "".join(deltas) == "hi from workbuddy", (status, names, deltas))
    control(wb, mode="tool")
    status, raw = call(base, "POST", "/v1/messages", key=MAIN_KEY,
                       body={"model": "wb-model", "max_tokens": 32, "stream": True, "tools": anthropic_tools,
                             "messages": [{"role": "user", "content": "hi"}]})
    events = parse_sse(raw.decode("utf-8", "replace"))
    starts = [json.loads(data)["content_block"] for name, data in events if name == "content_block_start"]
    partials = [json.loads(data)["delta"]["partial_json"] for name, data in events
                if name == "content_block_delta" and json.loads(data)["delta"]["type"] == "input_json_delta"]
    stop_reason = next((json.loads(data)["delta"]["stop_reason"] for name, data in events
                        if name == "message_delta"), None)
    check("流式工具调用转成 input_json_delta",
          starts and starts[0]["type"] == "tool_use" and starts[0]["name"] == "get_weather"
          and json.loads("".join(partials)) == {"city": "Shanghai"} and stop_reason == "tool_use",
          (status, starts, partials, stop_reason))
    control(wb, mode="text")

    # ── 错误体也跟着协议走 ──
    control(wb, fail=True)
    status, body = jcall(base, "/v1/messages", key=MAIN_KEY,
                         body={"model": "wb-model", "max_tokens": 8, "messages": [{"role": "user", "content": "hi"}]})
    check("上游错误转成 Anthropic 错误体",
          status == 503 and body.get("type") == "error"
          and body["error"]["message"] == "no healthy account", (status, body))
    control(wb, fail=False)

    # ── 原生协议优先 ──
    status, body = jcall(base, "/v1/messages", key=MAIN_KEY,
                         body={"model": "shared-model", "max_tokens": 8, "messages": [{"role": "user", "content": "hi"}]})
    check("同一模型在多个池都有时优先用原生协议的上游",
          status == 200 and body.get("upstream") == "trae", (status, body))

    # ── OpenAI 客户端 → Anthropic 上游（非流式）──
    before = key_used(base, MAIN_KEY)
    status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={
        "model": "anth-model", "max_tokens": 64, "stop": ["STOP"], "tool_choice": "auto",
        "tools": [{"type": "function", "function": {"name": "get_weather", "description": "查天气",
                                                    "parameters": {"type": "object",
                                                                   "properties": {"city": {"type": "string"}}}}},
                  ],
        "messages": [
            {"role": "system", "content": "你是助手"},
            {"role": "user", "content": "上海天气"},
            {"role": "assistant", "content": None, "tool_calls": [
                {"id": "call_1", "type": "function",
                 "function": {"name": "get_weather", "arguments": '{"city": "Shanghai"}'}}]},
            {"role": "tool", "tool_call_id": "call_1", "content": "晴"},
        ]})
    check("OpenAI 客户端能用只有 Anthropic 的上游",
          status == 200 and body["choices"][0]["message"]["content"] == "hi from anth"
          and body["choices"][0]["finish_reason"] == "stop"
          and body["usage"] == {"prompt_tokens": 8, "completion_tokens": 4, "total_tokens": 12}, (status, body))
    sent = last_request(anth)
    roles = [m["role"] for m in sent["messages"]]
    tool_result = sent["messages"][2]["content"][0]
    tool_use = sent["messages"][1]["content"][0]
    check("请求被转成 Anthropic 形状",
          sent.get("system") == "你是助手" and sent.get("max_tokens") == 64
          and sent.get("stop_sequences") == ["STOP"] and roles == ["user", "assistant", "user"]
          and sent["tools"][0]["input_schema"]["properties"]["city"]["type"] == "string"
          and tool_use["type"] == "tool_use" and tool_use["input"] == {"city": "Shanghai"}
          and tool_result == {"type": "tool_result", "tool_use_id": "call_1", "content": "晴"}, sent)
    delta = wait_delta(base, MAIN_KEY, before, 0.006)
    check("上游没有 rates 时按池价目表估算", abs(delta - 0.006) < 1e-9, delta)

    # ── OpenAI 客户端 → Anthropic 上游（流式）──
    status, raw = call(base, "POST", "/v1/chat/completions", key=MAIN_KEY,
                       body={"model": "anth-model", "stream": True,
                             "messages": [{"role": "user", "content": "hi"}]})
    events = parse_sse(raw.decode("utf-8", "replace"))
    chunks = [json.loads(data) for _name, data in events if data != "[DONE]"]
    texts = [c["choices"][0]["delta"].get("content") for c in chunks if c["choices"][0]["delta"].get("content")]
    check("Anthropic 事件流转成 OpenAI 增量块",
          status == 200 and events[-1][1] == "[DONE]"
          and chunks[0]["choices"][0]["delta"].get("role") == "assistant"
          and "".join(texts) == "hi from anth"
          and chunks[-1]["choices"][0]["finish_reason"] == "stop"
          and chunks[-1]["usage"]["total_tokens"] == 12, (status, chunks))
    control(anth, mode="tool")
    status, raw = call(base, "POST", "/v1/chat/completions", key=MAIN_KEY,
                       body={"model": "anth-model", "stream": True,
                             "messages": [{"role": "user", "content": "hi"}]})
    events = parse_sse(raw.decode("utf-8", "replace"))
    chunks = [json.loads(data) for _name, data in events if data != "[DONE]"]
    calls = [c["choices"][0]["delta"]["tool_calls"][0] for c in chunks
             if c["choices"][0]["delta"].get("tool_calls")]
    arguments = "".join(call["function"].get("arguments", "") for call in calls)
    check("流式工具调用转成 OpenAI tool_calls 增量",
          calls and calls[0]["function"]["name"] == "get_weather"
          and json.loads(arguments) == {"city": "Shanghai"}
          and chunks[-1]["choices"][0]["finish_reason"] == "tool_calls", (status, chunks))
    control(anth, mode="text")

    # ── count_tokens ──
    status, body = jcall(base, "/v1/messages/count_tokens", key=MAIN_KEY,
                         body={"model": "wb-model", "messages": [{"role": "user", "content": "上海天气怎么样"}]})
    check("count_tokens 给出估算值", status == 200 and body.get("input_tokens", 0) >= 1, (status, body))
    status, _ = jcall(base, "/v1/messages/count_tokens", body={"model": "wb-model", "messages": []})
    check("count_tokens 也要 key", status == 401, status)


def check_translation_extras(base: str, wb, anth) -> None:
    # ── top_k ──
    status, _ = jcall(base, "/v1/messages", key=MAIN_KEY, body={
        "model": "wb-model", "max_tokens": 32, "top_k": 5,
        "messages": [{"role": "user", "content": "hi"}]})
    check("Anthropic 的 top_k 透传给 OpenAI 上游",
          status == 200 and last_request(wb).get("top_k") == 5, (status, last_request(wb).get("top_k")))
    status, _ = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={
        "model": "anth-model", "top_k": 7, "messages": [{"role": "user", "content": "hi"}]})
    check("OpenAI 请求的 top_k 透传给 Anthropic 上游",
          status == 200 and last_request(anth).get("top_k") == 7, (status, last_request(anth).get("top_k")))

    # ── response_format ──
    status, _ = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={
        "model": "anth-model", "response_format": {"type": "json_object"},
        "messages": [{"role": "system", "content": "你是助手"}, {"role": "user", "content": "hi"}]})
    system = last_request(anth).get("system", "")
    check("response_format=json_object 转成系统指令",
          status == 200 and "JSON object" in system and system.startswith("你是助手"), (status, system))
    schema = {"type": "object", "properties": {"city": {"type": "string"}}}
    status, _ = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={
        "model": "anth-model",
        "response_format": {"type": "json_schema", "json_schema": {"name": "weather", "schema": schema}},
        "messages": [{"role": "user", "content": "hi"}]})
    system = last_request(anth).get("system", "")
    check("response_format=json_schema 把 schema 写进系统指令",
          status == 200 and "JSON schema" in system and '"city"' in system, (status, system))

    # ── thinking 非流式 ──
    control(wb, mode="thinking")
    status, body = jcall(base, "/v1/messages", key=MAIN_KEY, body={
        "model": "wb-model", "max_tokens": 32, "messages": [{"role": "user", "content": "hi"}]})
    blocks = body.get("content", [])
    check("OpenAI 的 reasoning_content 转成 Anthropic thinking 块",
          status == 200 and len(blocks) == 2
          and blocks[0] == {"type": "thinking", "thinking": "think-step", "signature": ""}
          and blocks[1] == {"type": "text", "text": "hi from workbuddy"}, (status, blocks))
    control(anth, mode="thinking")
    status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={
        "model": "anth-model", "messages": [{"role": "user", "content": "hi"}]})
    message = (body.get("choices") or [{}])[0].get("message", {})
    check("Anthropic 的 thinking 块转成 OpenAI reasoning_content",
          status == 200 and message.get("reasoning_content") == "think-step"
          and message.get("content") == "hi from anth", (status, message))

    # ── thinking 流式 ──
    control(wb, mode="thinking")
    status, raw = call(base, "POST", "/v1/messages", key=MAIN_KEY,
                       body={"model": "wb-model", "max_tokens": 32, "stream": True,
                             "messages": [{"role": "user", "content": "hi"}]})
    events = parse_sse(raw.decode("utf-8", "replace"))
    thinking_starts = [json.loads(data)["content_block"] for name, data in events
                       if name == "content_block_start"
                       and json.loads(data)["content_block"].get("type") == "thinking"]
    thinking_deltas = [json.loads(data)["delta"]["thinking"] for name, data in events
                       if name == "content_block_delta"
                       and json.loads(data)["delta"].get("type") == "thinking_delta"]
    text_deltas = [json.loads(data)["delta"]["text"] for name, data in events
                   if name == "content_block_delta" and json.loads(data)["delta"].get("type") == "text_delta"]
    check("流式 reasoning_content 转成 thinking_delta",
          status == 200 and thinking_starts and "".join(thinking_deltas) == "think-step"
          and "".join(text_deltas) == "hi from workbuddy",
          (status, thinking_starts, thinking_deltas, text_deltas))
    control(anth, mode="thinking")
    status, raw = call(base, "POST", "/v1/chat/completions", key=MAIN_KEY,
                       body={"model": "anth-model", "stream": True,
                             "messages": [{"role": "user", "content": "hi"}]})
    events = parse_sse(raw.decode("utf-8", "replace"))
    chunks = [json.loads(data) for _name, data in events if data != "[DONE]"]
    reasoning = "".join(c["choices"][0]["delta"].get("reasoning_content", "") for c in chunks)
    texts = "".join(c["choices"][0]["delta"].get("content", "") for c in chunks)
    check("流式 thinking_delta 转成 reasoning_content 增量",
          status == 200 and reasoning == "think-step" and texts == "hi from anth", (status, reasoning, texts))
    control(wb, mode="text")
    control(anth, mode="text")

    # ── thinking 块在请求历史里 ──
    status, _ = jcall(base, "/v1/messages", key=MAIN_KEY, body={
        "model": "wb-model", "max_tokens": 32,
        "messages": [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": [{"type": "thinking", "thinking": "先想一下"},
                                              {"type": "text", "text": "答案"}]},
            {"role": "user", "content": "继续"}]})
    sent = last_request(wb)
    assistant = next((m for m in sent.get("messages", []) if m.get("role") == "assistant"), {})
    check("Anthropic 历史里的 thinking 块转成 reasoning_content",
          status == 200 and assistant.get("reasoning_content") == "先想一下"
          and assistant.get("content") == "答案", (status, assistant))
    status, _ = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={
        "model": "anth-model",
        "messages": [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": "答案", "reasoning_content": "先想一下"},
            {"role": "user", "content": "继续"}]})
    sent = last_request(anth)
    assistant = next((m for m in sent.get("messages", []) if m.get("role") == "assistant"), {})
    first_block = (assistant.get("content") or [{}])[0]
    check("OpenAI 历史里的 reasoning_content 转成 thinking 块",
          status == 200 and first_block.get("type") == "thinking"
          and first_block.get("thinking") == "先想一下", (status, assistant))

    # ── n>1 ──
    control(anth, mode="text")
    status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={
        "model": "anth-model", "n": 2, "messages": [{"role": "user", "content": "hi"}]})
    choices = body.get("choices", [])
    check("n>1 在 Anthropic 上游上合并成多候选",
          status == 200 and len(choices) == 2 and [c.get("index") for c in choices] == [0, 1]
          and all(c.get("message", {}).get("content") == "hi from anth" for c in choices)
          and body.get("usage", {}).get("prompt_tokens") == 16, (status, body))
    status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={
        "model": "anth-model", "n": 2, "stream": True, "messages": [{"role": "user", "content": "hi"}]})
    check("stream + n>1 明确报不支持",
          status == 400 and body.get("error", {}).get("code") == "unsupported_parameter", (status, body))
    status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={
        "model": "wb-model", "n": 2, "messages": [{"role": "user", "content": "hi"}]})
    check("n>1 对原生 OpenAI 上游照常透传",
          status == 200 and last_request(wb).get("n") == 2, (status, body))


def check_streaming_and_quota(base: str, state_file: Path) -> None:
    # ── 原生流式透传 ──
    before = key_used(base, MAIN_KEY)
    status, raw = call(base, "POST", "/v1/chat/completions", key=MAIN_KEY,
                       body={"model": "shared-model", "stream": True})
    text = raw.decode("utf-8", "replace")
    check("原生流式响应原样透传", status == 200 and "hi from workbuddy" in text and "[DONE]" in text,
          (status, text[:200]))
    delta = wait_delta(base, MAIN_KEY, before, 0.5)
    check("流式 usage 也被记账", abs(delta - 0.5) < 1e-6, delta)

    # ── key 额度上限 ──
    status, body = jcall(base, "/v1/chat/completions", key=LIMITED_KEY, body={"model": "shared-model"})
    check("限额内的请求放行", status == 200, (status, body))
    status, body = jcall(base, "/v1/chat/completions", key=LIMITED_KEY, body={"model": "shared-model"})
    check("key 额度用尽后拒绝", status == 429 and body.get("error", {}).get("code") == "key_quota_exhausted",
          (status, body))

    # ── 账本落盘 ──
    persisted = False
    if state_file.is_file():
        data = json.loads(state_file.read_text(encoding="utf-8"))
        persisted = data.get("keys", {}).get("main", {}).get("requests", 0) > 0
    check("用量账本已落盘", persisted, state_file)


def check_quota_details(base: str) -> None:
    # ── 按模型限额 ──
    status, body = jcall(base, "/v1/chat/completions", key=MODEL_LIMITED_KEY, body={"model": "shared-model"})
    check("模型限额内放行", status == 200, (status, body))
    status, body = jcall(base, "/v1/chat/completions", key=MODEL_LIMITED_KEY, body={"model": "shared-model"})
    check("模型额度用尽后拒绝",
          status == 429 and body.get("error", {}).get("code") == "model_quota_exhausted", (status, body))
    status, body = jcall(base, "/v1/chat/completions", key=MODEL_LIMITED_KEY, body={"model": "trae-model"})
    check("其他模型不受该限额影响", status == 200, (status, body))
    status, body = jcall(base, "/v1/quota", key=MODEL_LIMITED_KEY, method="GET")
    models = body.get("key", {}).get("models", {})
    check("按模型账本可见",
          models.get("shared-model", {}).get("used_credits") == 0.5
          and models["shared-model"]["quota_credits"] == 0.5
          and models["shared-model"]["remaining_credits"] == 0.0
          and models.get("trae-model", {}).get("used_credits") == 0.002, models)

    # ── 额度告警 ──
    status, _raw, headers = call_full(base, "POST", "/v1/chat/completions", key=WARN_KEY,
                                      body={"model": "shared-model"})
    check("首个请求带额度响应头",
          status == 200 and headers.get("x-poolgate-key-quota") == "1.0"
          and headers.get("x-poolgate-key-remaining") == "1.0"
          and "key_quota_low" not in headers.get("x-poolgate-warning", ""), (status, headers))
    status, body = jcall(base, "/v1/quota", key=WARN_KEY, method="GET")
    warnings = body.get("warnings", [])
    check("额度视图列出告警", "key_quota_low" in warnings and "upstream_low:trae" in warnings, warnings)
    rows = {r["name"]: r for r in body.get("upstreams", [])}
    check("上游低额度被标记",
          rows["trae"]["low_credits"] is True and rows["workbuddy"]["low_credits"] is False, rows)
    status, _raw, headers = call_full(base, "POST", "/v1/chat/completions", key=WARN_KEY,
                                      body={"model": "shared-model"})
    check("剩余额度低于阈值时告警",
          status == 200 and headers.get("x-poolgate-key-remaining") == "0.5"
          and "key_quota_low" in headers.get("x-poolgate-warning", ""), (status, headers))


def check_refresh(ttl_base: str, bg_base: str, wb) -> None:
    # ── 强制刷新 ──
    status, body = jcall(ttl_base, "/v1/quota", key=MAIN_KEY, method="GET")
    check("长 TTL 网关首次读到额度", status == 200 and body.get("total_credits") == 400.0, body)
    control(wb, credits=500.0)
    status, body = jcall(ttl_base, "/v1/quota", key=MAIN_KEY, method="GET")
    check("TTL 未过期时不会自动重读", body.get("total_credits") == 400.0, body)
    status, body = jcall(ttl_base, "/v1/quota?refresh=1", key=MAIN_KEY, method="GET")
    check("refresh=1 强制重读上游额度", body.get("total_credits") == 600.0, body)
    control(wb, credits=300.0)

    # ── 后台刷新 ──
    deadline = time.time() + 5.0
    body = {}
    while time.time() < deadline:
        _status, body = jcall(bg_base, "/healthz", method="GET")
        if body.get("total_credits") == 400.0:
            break
        time.sleep(0.2)
    check("后台刷新前读到当前额度", body.get("total_credits") == 400.0, body)
    control(wb, credits=500.0)
    time.sleep(2.5)
    status, body = jcall(bg_base, "/healthz", method="GET")
    check("后台定时刷新让额度自己更新", body.get("total_credits") == 600.0, body)
    control(wb, credits=300.0)


def check_ops(base: str, workdir: Path) -> None:
    # ── 只存哈希的 key ──
    status, body = jcall(base, "/v1/models", key=HASHED_KEY, method="GET")
    check("配置里只存哈希的 key 能鉴权", status == 200 and body.get("object") == "list", (status, body))

    # ── 管理接口鉴权 ──
    status, body = jcall(base, "/admin/keys", method="GET")
    check("管理接口没有口令被拒", status == 403, (status, body))
    status, body = jcall(base, "/admin/keys", key="wrong-admin", method="GET")
    check("管理口令错误被拒", status == 403, (status, body))
    # 非 ASCII 凭据：浏览器按 UTF-8 字节发，服务端解成非 ASCII 字符。
    # 旧实现用 hmac.compare_digest(str, str) 会抛 TypeError → 500；正确行为是 403。
    bad_token = "中文令牌".encode("utf-8").decode("latin-1")
    status, raw = call(base, "GET", "/admin/keys", key=bad_token)
    check("管理鉴权：非 ASCII 令牌回 403（不是 500）", status == 403, (status, raw[:120]))
    status, body = jcall(base, "/admin/keys", key=ADMIN_TOKEN, method="GET")
    rows = body.get("keys", []) if status == 200 else []
    check("管理接口列出 key 且不露明文",
          status == 200 and any(k.get("name") == "main" for k in rows)
          and all("key" not in k and "key_sha256" not in k and k.get("key_hint") for k in rows),
          (status, body))

    # ── 增 key ──
    status, body = jcall(base, "/admin/keys", key=ADMIN_TOKEN, body={"name": "ops-created", "quota_credits": 5})
    created = body.get("key", "")
    check("创建 key 时返回一次明文", status == 201 and created.startswith("pg-"), (status, body))
    status, _ = jcall(base, "/v1/models", key=created, method="GET")
    check("新 key 立即可用", status == 200, status)
    config_path = workdir / "main.json"
    entry = next((k for k in json.loads(config_path.read_text(encoding="utf-8"))["keys"]
                  if k.get("name") == "ops-created"), {})
    check("配置文件里只落哈希", entry.get("key_sha256") == hash_key(created) and "key" not in entry, entry)
    status, _ = jcall(base, "/admin/keys", key=ADMIN_TOKEN, body={"name": "ops-created"})
    check("重名 key 被拒", status == 409, status)

    # ── 改 key ──
    status, body = jcall(base, "/admin/keys/ops-created", key=ADMIN_TOKEN, body={"enabled": False},
                         method="PATCH")
    check("停用 key 生效", status == 200, (status, body))
    status, _ = jcall(base, "/v1/models", key=created, method="GET")
    check("停用后该 key 被拒", status == 401, status)
    status, _ = jcall(base, "/admin/keys/ops-created", key=ADMIN_TOKEN, body={"enabled": True}, method="PATCH")
    status2, _ = jcall(base, "/v1/models", key=created, method="GET")
    check("重新启用后恢复可用", status == 200 and status2 == 200, (status, status2))
    rotated = "pg-rotated-key"
    status, body = jcall(base, "/admin/keys/ops-created", key=ADMIN_TOKEN, body={"key": rotated}, method="PATCH")
    check("轮换 key 返回新明文", status == 200 and body.get("key") == rotated, (status, body))
    old_status, _ = jcall(base, "/v1/models", key=created, method="GET")
    new_status, _ = jcall(base, "/v1/models", key=rotated, method="GET")
    check("轮换后旧 key 失效、新 key 可用", old_status == 401 and new_status == 200, (old_status, new_status))

    # ── 删 key ──
    status, body = jcall(base, "/admin/keys/ops-created", key=ADMIN_TOKEN, method="DELETE")
    check("删除 key 生效", status == 200 and body.get("deleted") == "ops-created", (status, body))
    status, _ = jcall(base, "/v1/models", key=rotated, method="GET")
    check("删除后该 key 被拒", status == 401, status)
    status, _ = jcall(base, "/admin/keys/ops-created", key=ADMIN_TOKEN, method="DELETE")
    check("删不存在的 key 返回 404", status == 404, status)

    # ── 账本与上游状态 ──
    status, body = jcall(base, "/admin/usage", key=ADMIN_TOKEN, method="GET")
    check("管理接口能看账本",
          status == 200 and "main" in body.get("keys", {}) and "workbuddy" in body.get("upstreams", {}), body)
    status, body = jcall(base, "/admin/upstreams", key=ADMIN_TOKEN, method="GET")
    check("管理接口能看上游状态", status == 200 and len(body.get("upstreams", [])) == 3, body)

    # ── 配置热加载 ──
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    raw["keys"].append({"name": "hot-added", "key": "pg-hot-added"})
    raw["_custom_field"] = "keep-me"
    good = json.dumps(raw, ensure_ascii=False, indent=2)
    config_path.write_text(good, encoding="utf-8")
    status, _ = jcall(base, "/v1/models", key="pg-hot-added", method="GET")
    check("改配置文件后不用重启即生效", status == 200, status)
    status, body = jcall(base, "/admin/reload", key=ADMIN_TOKEN, body={})
    check("手动重载成功", status == 200 and body.get("reloaded") is True, (status, body))

    config_path.write_text("{ 这不是 JSON", encoding="utf-8")
    status, _ = jcall(base, "/v1/models", key=MAIN_KEY, method="GET")
    check("配置写坏时继续用旧配置服务", status == 200, status)
    config_path.write_text(good, encoding="utf-8")

    status, body = jcall(base, "/admin/keys", key=ADMIN_TOKEN, body={"name": "ops-temp"})
    after = json.loads(config_path.read_text(encoding="utf-8"))
    check("管理接口写回配置时保留未知字段",
          status == 201 and after.get("_custom_field") == "keep-me", (status, after.get("_custom_field")))
    status, _ = jcall(base, "/v1/models", key="pg-hot-added", method="GET")
    check("管理接口改 key 后其余 key 不受影响", status == 200, status)
    jcall(base, "/admin/keys/ops-temp", key=ADMIN_TOKEN, method="DELETE")


def check_last_key_guard(base: str) -> None:
    status, body = jcall(base, "/admin/keys", key=ADMIN_TOKEN, method="GET")
    names = [k["name"] for k in body.get("keys", [])]
    removed = sum(jcall(base, f"/admin/keys/{name}", key=ADMIN_TOKEN, method="DELETE")[0] == 200
                  for name in names[1:])
    status, body = jcall(base, f"/admin/keys/{names[0]}", key=ADMIN_TOKEN, method="DELETE")
    check("最后一把 key 不允许删", removed == len(names) - 1 and status == 409,
          (removed, len(names), status, body))


def check_keygen() -> None:
    result = subprocess.run([sys.executable, "-B", "-m", "poolgate", "keygen"], cwd=str(ROOT),
                            capture_output=True, text=True, encoding="utf-8")
    fields = {}
    for line in result.stdout.splitlines():
        name, _, value = line.partition(":")
        if value:
            fields[name.strip()] = value.strip()
    key, digest = fields.get("key", ""), fields.get("key_sha256", "")
    check("keygen 生成的 key 与哈希对得上",
          result.returncode == 0 and key.startswith("pg-") and digest == hash_key(key),
          result.stdout + result.stderr)


class CaptureServer:
    """接收 webhook / 飞书 消息的本地 HTTP 服务。"""

    def __init__(self):
        self.received: list[dict] = []
        self._lock = threading.Lock()
        capture = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                with capture._lock:
                    capture.received.append({"path": self.path, "headers": dict(self.headers),
                                             "body": raw.decode("utf-8", "replace")})
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def snapshot(self, path: str | None = None) -> list[dict]:
        with self._lock:
            return [item for item in self.received if path is None or item["path"] == path]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class FakeSmtp:
    """最小 SMTP 服务：只够收下一封邮件的 DATA。"""

    def __init__(self):
        self.messages: list[str] = []
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self.port = self._sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn) -> None:
        file = conn.makefile("rwb")
        try:
            file.write(b"220 fake smtp\r\n")
            file.flush()
            data_mode, buf = False, []
            while True:
                line = file.readline()
                if not line:
                    break
                if data_mode:
                    if line in (b".\r\n", b".\n"):
                        data_mode = False
                        self.messages.append(b"".join(buf).decode("utf-8", "replace"))
                        buf = []
                        file.write(b"250 OK\r\n")
                        file.flush()
                    else:
                        buf.append(line)
                    continue
                cmd = line.decode("utf-8", "replace").strip().upper()
                if cmd.startswith(("EHLO", "HELO")):
                    file.write(b"250 fake\r\n")
                elif cmd.startswith(("MAIL FROM", "RCPT TO")):
                    file.write(b"250 OK\r\n")
                elif cmd.startswith("DATA"):
                    data_mode = True
                    file.write(b"354 go ahead\r\n")
                elif cmd.startswith("QUIT"):
                    file.write(b"221 bye\r\n")
                    file.flush()
                    break
                else:
                    file.write(b"250 OK\r\n")
                file.flush()
        except OSError:
            pass
        finally:
            try:
                file.close()
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop = True
        try:
            self._sock.close()
        except OSError:
            pass


def wait_until(predicate, timeout: float = 3.0, interval: float = 0.05) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def check_notify(base: str, capture: CaptureServer, smtp: FakeSmtp) -> None:
    # 第一个请求触发 upstream_low:trae
    status, _ = jcall(base, "/v1/chat/completions", key=WARN_KEY, body={"model": "shared-model"})
    delivered = wait_until(lambda: len(capture.snapshot("/hook")) >= 1 and len(capture.snapshot("/feishu")) >= 1
                           and len(smtp.messages) >= 1)
    hook = capture.snapshot("/hook")
    payload = json.loads(hook[0]["body"]) if hook else {}
    headers = {k.lower(): v for k, v in (hook[0]["headers"].items() if hook else [])}
    check("额度告警触发 webhook 通知",
          status == 200 and delivered and payload.get("tag") == "upstream_low:trae"
          and "PoolGate" in payload.get("text", "") and headers.get("x-test") == "1", (status, payload, headers))
    feishu = capture.snapshot("/feishu")
    feishu_payload = json.loads(feishu[0]["body"]) if feishu else {}
    check("额度告警触发飞书通知",
          feishu_payload.get("msg_type") == "text"
          and "[PoolGate]" in feishu_payload.get("content", {}).get("text", ""), feishu_payload)
    check("额度告警触发邮件通知", any("PoolGate" in message for message in smtp.messages), smtp.messages[:1])

    # 第二个请求让 WARN_KEY 剩余额度降到一半 → 触发 key_quota_low
    jcall(base, "/v1/chat/completions", key=WARN_KEY, body={"model": "shared-model"})
    ok2 = wait_until(lambda: len(capture.snapshot("/hook")) >= 2)
    tags = [json.loads(item["body"]).get("tag") for item in capture.snapshot("/hook")]
    check("新的告警标签会再次通知", ok2 and "key_quota_low" in tags, tags)

    # 第三个请求把额度用完 → 触发 key_quota_exhausted
    status3, _ = jcall(base, "/v1/chat/completions", key=WARN_KEY, body={"model": "shared-model"})
    ok3 = wait_until(lambda: len(capture.snapshot("/hook")) >= 3)
    tags = [json.loads(item["body"]).get("tag") for item in capture.snapshot("/hook")]
    check("额度用尽也会通知", status3 == 429 and ok3 and "key_quota_exhausted" in tags, (status3, tags))

    # 测试接口
    before = len(capture.snapshot("/hook"))
    status, body = jcall(base, "/admin/notify/test", key=ADMIN_TOKEN, body={})
    channels = {item.get("channel"): item.get("ok") for item in body.get("results", [])}
    check("管理接口可发测试通知",
          status == 200 and body.get("ok") is True
          and channels == {"webhook": True, "feishu": True, "email": True}, (status, body))
    check("测试通知被三个渠道收到",
          wait_until(lambda: len(capture.snapshot("/hook")) >= before + 1 and len(smtp.messages) >= 2),
          (len(capture.snapshot("/hook")), len(smtp.messages)))
    status, _ = jcall(base, "/admin/notify/test", body={})
    check("测试通知接口需要管理口令", status == 403, status)


def check_notifier_dedupe(capture: CaptureServer) -> None:
    config = NotifyConfig(min_interval=60, webhook_url=f"http://127.0.0.1:{capture.port}/dedupe")
    notifier = Notifier(config)
    notifier.start()
    try:
        first = notifier.emit("same-tag", "first")
        second = notifier.emit("same-tag", "second")
        third = notifier.emit("other-tag", "third")
        delivered = wait_until(lambda: len(capture.snapshot("/dedupe")) >= 2)
        time.sleep(0.2)
        count = len(capture.snapshot("/dedupe"))
    finally:
        notifier.stop()
    check("同一告警在去抖窗口内只发一次",
          first and not second and third and delivered and count == 2, (first, second, third, count))


def check_credentials(base: str) -> None:
    # 上游 key 分别来自环境变量与 DPAPI 密文，管理口令来自 DPAPI 密文
    status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={"model": "shared-model"})
    check("DPAPI 加密的上游 key 能解开并鉴权成功",
          status == 200 and body.get("upstream") == "workbuddy", (status, body))
    status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={"model": "trae-model"})
    check("环境变量注入的上游 key 生效", status == 200 and body.get("upstream") == "trae", (status, body))
    status, body = jcall(base, "/admin/keys", key=ADMIN_TOKEN, method="GET")
    check("DPAPI 加密的管理口令可用", status == 200 and len(body.get("keys", [])) > 0, (status, body))
    status, _ = jcall(base, "/admin/keys", key="wrong-admin", method="GET")
    check("错误的管理口令仍被拒", status == 403, status)


def check_protect_cli() -> None:
    if sys.platform != "win32":
        check("DPAPI 仅 Windows 可用（当前平台跳过）", True)
        return
    secret = "s3cr3t-测试-凭据"
    result = subprocess.run([sys.executable, "-B", "-m", "poolgate", "protect", secret], cwd=str(ROOT),
                            capture_output=True, text=True, encoding="utf-8")
    out = result.stdout.strip()
    ok = result.returncode == 0 and out.startswith("dpapi:") and unprotect(out) == secret
    check("protect 生成的 DPAPI 密文能解回原文", ok, result.stdout + result.stderr)


def check_secret_config_errors(workdir: Path, ports: dict) -> None:
    base = build_config(9999, ports, "dummy-state.json",
                        {"refresh_seconds": 0, "models_refresh_seconds": 0})
    source = workdir / "dummy.json"
    missing = json.loads(json.dumps(base))
    missing["upstreams"][0]["api_key"] = "env:POOLGATE_MISSING_VAR_XYZ"
    broken = json.loads(json.dumps(base))
    broken["upstreams"][0]["api_key"] = "dpapi:not-valid-base64!!"
    both = json.loads(json.dumps(base))
    both["admin"] = {"token_sha256": "a" * 64, "token_env": "SOME_VAR"}
    for name, raw in (("环境变量未设置时拒绝启动", missing),
                      ("dpapi 密文损坏时拒绝启动", broken),
                      ("管理口令多种来源只能填一个", both)):
        try:
            parse(raw, source)
        except ConfigError:
            check(name, True)
        else:
            check(name, False, "没有抛出 ConfigError")
    bad_match = json.loads(json.dumps(base))
    bad_match["pool"]["model_match"] = "bogus"
    try:
        parse(bad_match, source)
    except ConfigError:
        check("model_match 非法值被拒", True)
    else:
        check("model_match 非法值被拒", False, "没有抛出 ConfigError")


def check_web_console(base: str, workdir: Path, trae) -> None:
    # ── 网页控制台 ──
    status, raw = call(base, "GET", "/")
    check("网页控制台首页可访问",
          status == 200 and b"PoolGate" in raw and b"<html" in raw.lower(), (status, len(raw)))
    status, body = jcall(base, "/admin/session", method="GET")
    check("管理会话接口需要口令", status == 403, (status, body))
    status, body = jcall(base, "/admin/session", key=ADMIN_TOKEN, method="GET")
    check("管理会话接口口令正确时通过", status == 200 and body.get("ok") is True, (status, body))

    status, raw = call(base, "GET", "/admin/config", key=ADMIN_TOKEN)
    config_text = raw.decode("utf-8", "replace")
    config = json.loads(config_text)
    names = [u["name"] for u in config.get("upstreams", [])]
    check("配置接口返回上游列表且不泄露明文 key",
          status == 200 and names == ["trae", "workbuddy", "anth"]
          and TRAE_UPSTREAM_KEY not in config_text and WB_UPSTREAM_KEY not in config_text
          and config["upstreams"][0]["api_key_set"] is True
          and config["upstreams"][0]["api_key_source"] == "plain", (status, names))
    check("配置接口不泄露 key 哈希与口令",
          all("key_sha256" not in k and "key" not in k for k in config.get("keys", []))
          and hash_key(ADMIN_TOKEN) not in config_text and ADMIN_TOKEN not in config_text,
          list(config.keys()))

    # ── 模型接口 ──
    status, body = jcall(base, "/admin/models", key=ADMIN_TOKEN, method="GET")
    models = {m["id"]: m for m in body.get("models", [])}
    check("管理接口返回按上游分家的模型列表",
          status == 200 and "trae/shared-model" in models and "workbuddy/shared-model" in models
          and models["trae/shared-model"]["owners"] == ["trae"]
          and models["workbuddy/shared-model"]["owners"] == ["workbuddy"]
          and models["trae/shared-model"]["available"] is True, (status, models.get("trae/shared-model")))
    check("模型列表带出积分倍率与上下文（上下文已统一覆盖为 100 万）",
          models.get("trae/shared-model", {}).get("consumption_rate") == 0.12
          and models.get("trae/shared-model", {}).get("context_window") == 1000000
          and models.get("trae/shared-model", {}).get("source_labels") == ["Trae"],
          models.get("trae/shared-model"))

    # ── 修改上游 ──
    status, body = jcall(base, "/admin/upstreams/trae", key=ADMIN_TOKEN, body={"weight": 2.0}, method="PATCH")
    _s, quota = jcall(base, "/v1/quota", key=MAIN_KEY, method="GET")
    check("网页接口改上游权重后立即生效",
          status == 200 and abs(quota.get("total_credits", -1) - 500.0) < 1e-6, (status, quota.get("total_credits")))
    status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={"model": "trae-model"})
    check("只改权重不会动到已配置的上游 key", status == 200 and body.get("upstream") == "trae", (status, body))
    jcall(base, "/admin/upstreams/trae", key=ADMIN_TOKEN, body={"weight": 1.0}, method="PATCH")

    # ── 新增 / 删除上游 ──
    trae_url = f"http://127.0.0.1:{trae.server_address[1]}"
    status, body = jcall(base, "/admin/upstreams", key=ADMIN_TOKEN, body={
        "name": "trae-extra", "base_url": trae_url, "api_key": TRAE_UPSTREAM_KEY,
        "protocols": ["openai"], "quota": "trae"}, method="POST")
    _s, quota = jcall(base, "/v1/quota", key=MAIN_KEY, method="GET")
    check("网页接口可新增上游并并入额度池",
          status == 201 and abs(quota.get("total_credits", -1) - 500.0) < 1e-6, (status, quota.get("total_credits")))
    status, body = jcall(base, "/admin/upstreams/trae-extra", key=ADMIN_TOKEN, method="DELETE")
    _s, quota = jcall(base, "/v1/quota", key=MAIN_KEY, method="GET")
    check("网页接口可删除上游并移出额度池",
          status == 200 and abs(quota.get("total_credits", -1) - 400.0) < 1e-6, (status, quota.get("total_credits")))
    status, _ = jcall(base, "/admin/upstreams/nope", key=ADMIN_TOKEN, method="DELETE")
    check("删除不存在的上游返回 404", status == 404, status)

    # ── 池设置 ──
    status, body = jcall(base, "/admin/pool", key=ADMIN_TOKEN, body={"strategy": "round_robin"}, method="PATCH")
    _s, config = jcall(base, "/admin/config", key=ADMIN_TOKEN, method="GET")
    check("网页接口可改池策略", status == 200 and config["pool"]["strategy"] == "round_robin",
          (status, config["pool"]["strategy"]))
    status, _ = jcall(base, "/admin/pool", key=ADMIN_TOKEN, body={"strategy": "bogus"}, method="PATCH")
    check("非法池策略被拒", status == 400, status)
    jcall(base, "/admin/pool", key=ADMIN_TOKEN, body={"strategy": "quota_first"}, method="PATCH")

    # ── 通知设置 ──
    status, body = jcall(base, "/admin/notify", key=ADMIN_TOKEN,
                         body={"webhook": {"url": "http://127.0.0.1:1/hook"}}, method="PATCH")
    _s, config = jcall(base, "/admin/config", key=ADMIN_TOKEN, method="GET")
    check("网页接口可改通知设置",
          status == 200 and config["notify"]["webhook"]["url"] == "http://127.0.0.1:1/hook",
          (status, config["notify"]["webhook"]))
    jcall(base, "/admin/notify", key=ADMIN_TOKEN, body={"webhook": {"url": ""}}, method="PATCH")

    # ── 轮换 key（服务端生成）──
    status, body = jcall(base, "/admin/keys", key=ADMIN_TOKEN, body={"name": "rotate-test"}, method="POST")
    original = body.get("key", "")
    status, body = jcall(base, "/admin/keys/rotate-test", key=ADMIN_TOKEN, body={"rotate": True}, method="PATCH")
    rotated = body.get("key", "")
    old_status, _ = jcall(base, "/v1/models", key=original, method="GET")
    new_status, _ = jcall(base, "/v1/models", key=rotated, method="GET")
    check("轮换接口由服务端生成新 key 且旧 key 失效",
          status == 200 and rotated.startswith("pg-") and rotated != original
          and old_status == 401 and new_status == 200, (status, old_status, new_status))
    jcall(base, "/admin/keys/rotate-test", key=ADMIN_TOKEN, method="DELETE")


def check_last_upstream_guard(base: str) -> None:
    status, body = jcall(base, "/admin/upstreams", key=ADMIN_TOKEN, method="GET")
    names = [u["name"] for u in body.get("upstreams", [])]
    removed = sum(jcall(base, f"/admin/upstreams/{name}", key=ADMIN_TOKEN, method="DELETE")[0] == 200
                  for name in names[1:])
    status, body = jcall(base, f"/admin/upstreams/{names[0]}", key=ADMIN_TOKEN, method="DELETE")
    check("最后一个上游不允许删除",
          removed == len(names) - 1 and status == 409
          and body.get("error", {}).get("code") == "upstream_delete_blocked",
          (removed, len(names), status, body))


def check_model_match_modes(workdir: Path, ports: dict) -> None:
    """pool.model_match：strict 下上游没声明的模型直接拒绝；loose 下照常转发。"""
    pool = {"refresh_seconds": 0, "models_refresh_seconds": 0, "strategy": "quota_first",
            "failover_attempts": 2, "prefer_native": True, "quota_warn_ratio": 0.5,
            "upstream_low_credits": 150, "model_match": "loose",
            "pricing": {"default": {"prompt": 9.0, "completion": 9.0}}}
    proc, base, log_path, log = start_gateway(workdir, "loose", build_config(
        ports["loose"], ports, "loose-state.json", pool))
    try:
        if not wait_ready(base, proc):
            check("loose 模式的网关能启动", False,
                  log_path.read_text(encoding="utf-8", errors="replace"))
            return
        status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY,
                             body={"model": "brand-new-model"})
        check("loose 模式下上游没声明的模型也会转发",
              status == 200 and body.get("upstream") in ("trae", "workbuddy", "anth"), (status, body))
        status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY,
                             body={"model": "trae-model"})
        check("loose 模式下声明支持该模型的上游仍然优先",
              status == 200 and body.get("upstream") == "trae", (status, body))
        status, _ = jcall(base, "/admin/pool", key=ADMIN_TOKEN,
                          body={"model_match": "strict"}, method="PATCH")
        check("管理接口可切换模型匹配模式", status == 200, status)
        status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY,
                             body={"model": "brand-new-model"})
        check("切回 strict 后未知模型重新被拒",
              status == 503 and body.get("error", {}).get("code") == "no_upstream", (status, body))
        status, _ = jcall(base, "/admin/pool", key=ADMIN_TOKEN,
                          body={"model_match": "bogus"}, method="PATCH")
        check("非法模型匹配模式被拒", status == 400, status)
    finally:
        stop_gateway(proc, log)


def check_model_namespace(workdir: Path, ports: dict, trae, wb) -> None:
    """pool.model_namespace：同名模型按上游分家，带前缀只走那一家、失败不跨家转移。"""
    pool = {"refresh_seconds": 0, "models_refresh_seconds": 0, "strategy": "quota_first",
            "failover_attempts": 2, "prefer_native": True, "quota_warn_ratio": 0.5,
            "upstream_low_credits": 150, "model_match": "loose", "model_namespace": "prefix",
            "pricing": {"default": {"prompt": 9.0, "completion": 9.0}}}
    proc, base, log_path, log = start_gateway(workdir, "ns", build_config(
        ports["ns"], ports, "ns-state.json", pool))
    try:
        if not wait_ready(base, proc):
            check("分家模式的网关能启动", False,
                  log_path.read_text(encoding="utf-8", errors="replace"))
            return

        status, body = jcall(base, "/v1/models", key=MAIN_KEY, method="GET")
        ids = [m["id"] for m in body.get("data", [])]
        check("分家模式下模型列表带上游前缀",
              status == 200 and ids and all("/" in i for i in ids)
              and any(i.startswith("trae/") for i in ids)
              and any(i.startswith("workbuddy/") for i in ids), ids[:8])
        shared = sorted(i for i in ids if i.endswith("/shared-model"))
        check("同名模型按上游分成多条", len(shared) == 3, shared)

        status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY,
                             body={"model": "workbuddy/shared-model"})
        check("带前缀的模型只走指定的那家",
              status == 200 and body.get("upstream") == "workbuddy", (status, body))
        sent = last_request(wb)
        check("转发给上游时用的是裸模型名",
              sent.get("model") == "shared-model", sent.get("model"))

        status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY,
                             body={"model": "trae/shared-model"})
        check("换一个前缀就换一家", status == 200 and body.get("upstream") == "trae", (status, body))

        status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY,
                             body={"model": "shared-model"})
        check("不带前缀的裸模型名仍然可用（兼容老客户端）",
              status == 200 and body.get("upstream") in ("trae", "workbuddy"), (status, body))

        control(trae, fail=True)
        try:
            status, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY,
                                 body={"model": "trae/fail-model"})
            reached_wb = last_request(wb).get("model") == "fail-model"
            check("指定的上游失败时不跨家转移（额度各花各的）",
                  status >= 500 and not reached_wb, (status, body, reached_wb))
        finally:
            control(trae, fail=False)

        status, _ = jcall(base, "/admin/pool", key=ADMIN_TOKEN,
                          body={"model_namespace": "plain"}, method="PATCH")
        check("管理接口可切换模型命名空间", status == 200, status)
        status, body = jcall(base, "/v1/models", key=MAIN_KEY, method="GET")
        ids2 = [m["id"] for m in body.get("data", [])]
        check("plain 模式下模型列表恢复裸名",
              status == 200 and ids2 and all("/" not in i for i in ids2), ids2[:8])

        status, _ = jcall(base, "/admin/pool", key=ADMIN_TOKEN,
                          body={"model_namespace": "bogus"}, method="PATCH")
        check("非法模型命名空间被拒", status == 400, status)
    finally:
        stop_gateway(proc, log)


def check_stability(base: str, trae, wb) -> None:
    # ── 连接池复用 ──
    jcall(base, "/v1/quota", key=MAIN_KEY, method="GET")
    status, body = jcall(base, "/admin/pool", key=ADMIN_TOKEN, method="GET")
    connections = body.get("connections", {})
    check("上游连接被复用",
          status == 200 and connections.get("reused", 0) >= 1 and body.get("idle", 0) >= 1, body)

    # ── 每分钟请求上限 ──
    s1, _ = jcall(base, "/v1/chat/completions", key=BURST_KEY, body={"model": "shared-model"})
    s2, _ = jcall(base, "/v1/chat/completions", key=BURST_KEY, body={"model": "shared-model"})
    s3, body = jcall(base, "/v1/chat/completions", key=BURST_KEY, body={"model": "shared-model"})
    check("每分钟请求上限生效",
          s1 == 200 and s2 == 200 and s3 == 429 and body.get("error", {}).get("code") == "rate_limited",
          (s1, s2, s3, body))

    # ── 单 key 并发上限 ──
    control(wb, delay=0.6)
    try:
        with ThreadPoolExecutor(max_workers=2) as workers:
            futures = [workers.submit(jcall, base, "/v1/chat/completions", key=SINGLE_KEY,
                                      body={"model": "wb-model"}) for _ in range(2)]
            results = [future.result() for future in futures]
    finally:
        control(wb, delay=0.0)
    statuses = sorted(result[0] for result in results)
    codes = [result[1].get("error", {}).get("code") for result in results if result[0] == 429]
    check("单 key 并发上限生效，排不上的被拒",
          statuses == [200, 429] and codes == ["concurrency_limited"], results)

    # ── 熔断 ──
    control(wb, fail=True)
    try:
        s1, _ = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={"model": "wb-model"})
        s2, _ = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={"model": "wb-model"})
        _status, quota = jcall(base, "/v1/quota", key=MAIN_KEY, method="GET")
        rows = {r["name"]: r for r in quota.get("upstreams", [])}
        check("连续失败后上游熔断",
              s1 == 503 and s2 == 503 and rows["workbuddy"]["circuit"] == "open"
              and rows["workbuddy"]["consecutive_failures"] == 2, (s1, s2, rows.get("workbuddy")))
        s3, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={"model": "wb-model"})
        check("熔断期间不再把请求发过去",
              s3 == 503 and body.get("error", {}).get("code") == "no_upstream", (s3, body))
    finally:
        control(wb, fail=False)
    time.sleep(2.3)
    s4, body = jcall(base, "/v1/chat/completions", key=MAIN_KEY, body={"model": "wb-model"})
    _status, quota = jcall(base, "/v1/quota", key=MAIN_KEY, method="GET")
    rows = {r["name"]: r for r in quota.get("upstreams", [])}
    check("冷却结束后熔断自动恢复",
          s4 == 200 and rows["workbuddy"]["circuit"] == "closed"
          and rows["workbuddy"]["consecutive_failures"] == 0, (s4, body, rows.get("workbuddy")))


# ── WorkBuddy 守护 / 主控进程管理 ────────────────────────────────────────────


class FakeWb2api:
    """假 wb2api：/status 返回账号状态，/admin/accounts/{uid}/refresh 返回指定结果，
    /admin/accounts/{uid}/probe 返回探活结果（补丁 0083）。"""

    def __init__(self, refresh_status: int = 200, refresh_body: str = "{}",
                 probe_status: int = 404, probe_body: str = "{}"):
        self.refresh_status = refresh_status
        self.refresh_body = refresh_body
        self.probe_status = probe_status
        self.probe_body = probe_body
        self.refresh_calls: list[str] = []
        self.probe_calls: list[str] = []
        self.status_payload: dict = {"accounts": []}
        fake = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def _send(self, status, payload):
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path.startswith("/status"):
                    self._send(200, fake.status_payload)
                    return
                self._send(404, {"error": "not found"})

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                if "/refresh" in self.path:
                    fake.refresh_calls.append(self.path)
                    body = json.loads(fake.refresh_body) if fake.refresh_body else {}
                    self._send(fake.refresh_status, body)
                    return
                if "/probe" in self.path:
                    fake.probe_calls.append(self.path)
                    body = json.loads(fake.probe_body) if fake.probe_body else {}
                    self._send(fake.probe_status, body)
                    return
                self._send(404, {"error": "not found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def base_url(self) -> str:
        return "http://127.0.0.1:%d" % self.port

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def check_workbuddy_guard(workdir: Path) -> None:
    """守护：掉线检测 → 自动刷新 → 12153 判定重登 → 写账号文件 → 设备流登录。"""
    from poolgate import wbguard

    # 1) 掉线 + 刷新返回 12153 → 判定「需要重新扫码登录」
    fake = FakeWb2api(
        refresh_status=502,
        refresh_body=json.dumps({"ok": False, "code": "session_dead",
                                 "message": "refresh token 已被上游作废（12153 invalid_grant）",
                                 "relogin_required": True}))
    fake.status_payload = {"accounts": [{"uid": "u1", "nickname": "n1", "credits": 0,
                                         "disabled": True, "disabled_reason": "401 auth rejected"}]}
    guard = wbguard.WorkBuddyGuard(fake.base_url, "wb-key", workdir / "wb-auths", data_dir=workdir)
    guard.check()
    status = guard.status()
    check("守护：识别出 WorkBuddy 账号掉线", status["state"] == "relogin_required", status)
    check("守护：掉线后自动调用过一次刷新", len(fake.refresh_calls) == 1, fake.refresh_calls)
    kinds = [e["kind"] for e in status["events"]]
    check("守护：掉线时间线留痕", "offline" in kinds and "relogin_required" in kinds, kinds)
    fake.close()

    # 2) 刷新成功 → 账号恢复在线
    fake2 = FakeWb2api(refresh_status=200, refresh_body=json.dumps({"ok": True, "uid": "u1"}))
    fake2.status_payload = {"accounts": [{"uid": "u1", "nickname": "n1", "credits": 12.5,
                                          "disabled": True, "disabled_reason": "401 auth rejected"}]}
    guard2 = wbguard.WorkBuddyGuard(fake2.base_url, "wb-key", workdir / "wb-auths2", data_dir=workdir)
    guard2.check()
    check("守护：刷新成功后账号恢复在线", guard2.status()["state"] == "online", guard2.status())
    fake2.close()

    # 3) 写账号文件：形状必须与 wb2api 的嵌套形一致
    auth_dir = workdir / "wb-auths3"
    guard3 = wbguard.WorkBuddyGuard(fake2.base_url, "wb-key", auth_dir, data_dir=workdir)
    path = guard3._write_auth({"uid": "u9", "enterprise_id": "e1", "nickname": "小明",
                               "access_token": "AT", "refresh_token": "RT",
                               "expires_in": 3600, "domain": "www.codebuddy.cn", "realm": "cn"})
    doc = json.loads(path.read_text(encoding="utf-8"))
    check("守护：账号文件按 wb2api 的嵌套形写入",
          doc["account"]["uid"] == "u9" and doc["auth"]["accessToken"] == "AT"
          and doc["auth"]["refreshToken"] == "RT" and doc["auth"]["realm"] == "cn", doc)
    check("守护：账号文件名带 uid", path.name == "workbuddy-u9.json", path.name)

    # 4) 设备流登录：申请 state → 未扫码时 pending → 扫码后拿到 token 与账号
    state_box = {"scanned": False}

    class LoginHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send(self, status, payload):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            self._send(200, {"code": 0, "data": {
                "state": "st-1",
                "authUrl": "https://www.codebuddy.cn/login/?platform=CLI&state=st-1"}})

        def do_GET(self):
            if "auth/token" in self.path:
                if not state_box["scanned"]:
                    self._send(200, {"code": 1, "msg": "login ing"})
                    return
                self._send(200, {"code": 0, "data": {
                    "accessToken": "AT2", "refreshToken": "RT2",
                    "expiresIn": 3600, "domain": "www.codebuddy.cn"}})
                return
            if "login/account" in self.path:
                self._send(200, {"code": 0, "data": {"uid": "u77", "enterpriseId": "", "nickname": "n77"}})
                return
            self._send(404, {})

    lsrv = ThreadingHTTPServer(("127.0.0.1", 0), LoginHandler)
    threading.Thread(target=lsrv.serve_forever, daemon=True).start()
    client = wbguard.WorkBuddyLogin("cn")
    client.base = "http://127.0.0.1:%d" % lsrv.server_address[1]
    client.origin = "https://www.codebuddy.cn"
    st = client.start()
    check("登录：能申请到设备流 state", st.state == "st-1", st)
    check("登录：没扫码时轮询返回 pending", client.poll(st.state) is None)
    state_box["scanned"] = True
    result = client.poll(st.state)
    check("登录：扫码后拿到 token 与账号",
          bool(result) and result["uid"] == "u77" and result["access_token"] == "AT2", result)
    lsrv.shutdown()
    lsrv.server_close()

    # 5) 探活（补丁 0083）：wb2api 没把账号标 disabled，但凭证其实已经失效
    #    ——这是旧守护会漏掉的那一类：面板说「在线」，账号其实已经死了。
    fake5 = FakeWb2api(
        refresh_status=502,
        refresh_body=json.dumps({"ok": False, "code": "session_dead",
                                 "message": "refresh token 已被上游作废（12153 invalid_grant）",
                                 "relogin_required": True}),
        probe_status=502,
        probe_body=json.dumps({"ok": False, "code": "session_dead", "auth_failed": True,
                                "message": "账号凭证失效"}))
    fake5.status_payload = {"accounts": [{"uid": "u1", "nickname": "n1", "credits": 0,
                                          "disabled": False, "disabled_reason": ""}]}
    guard5 = wbguard.WorkBuddyGuard(fake5.base_url, "wb-key", workdir / "wb-auths5", data_dir=workdir)
    guard5.check()
    st5 = guard5.status()
    check("守护：探活确实打过探活端点", len(fake5.probe_calls) == 1, fake5.probe_calls)
    check("守护：一次鉴权失败不立刻判死（RT 一次性，不能凭一次 401 就去刷）",
          st5["state"] == "online", st5)
    check("守护：一次探活失败不触发刷新", not fake5.refresh_calls, fake5.refresh_calls)
    # 第二次探活（把探测时刻回拨，强制本轮就再探一次）仍然失败 → 确认判死
    guard5._last_probe_ts = 0
    guard5.check()
    st5b = guard5.status()
    check("守护：连续两次探活鉴权失败才判掉线（上游没标 disabled 也算）",
          st5b["state"] in ("offline", "relogin_required"), st5b)
    check("守护：判死后走刷新自愈", len(fake5.refresh_calls) == 1, fake5.refresh_calls)
    check("守护：探活判定掉线后判定需要重新登录", st5b["state"] == "relogin_required", st5b)
    fake5.close()

    # 6) 探活成功：账号在线，并把真实余额回填到面板（不再恒显示 0 额度）
    fake6 = FakeWb2api(probe_status=200,
                      probe_body=json.dumps({"ok": True, "uid": "u1", "credits": 880.5}))
    fake6.status_payload = {"accounts": [{"uid": "u1", "nickname": "n1", "credits": 0,
                                          "disabled": False, "disabled_reason": ""}]}
    guard6 = wbguard.WorkBuddyGuard(fake6.base_url, "wb-key", workdir / "wb-auths6", data_dir=workdir)
    guard6.check()
    st6 = guard6.status()
    check("守护：探活通过时账号在线", st6["state"] == "online", st6)
    check("守护：探活回填真实余额",
          st6["accounts"] and st6["accounts"][0]["credits"] == 880.5, st6["accounts"])
    check("守护：探活通过不触发刷新（RT 是一次性的，不能当探针滥用）",
          not fake6.refresh_calls, fake6.refresh_calls)
    fake6.close()

    # 7) 探活是上游抖动（5xx）→ 不判账号死亡，也不去动 RT
    fake7 = FakeWb2api(probe_status=502,
                      probe_body=json.dumps({"ok": False, "code": "server",
                                               "auth_failed": False, "message": "上游 5xx"}))
    fake7.status_payload = {"accounts": [{"uid": "u1", "nickname": "n1", "credits": 0,
                                          "disabled": False, "disabled_reason": ""}]}
    guard7 = wbguard.WorkBuddyGuard(fake7.base_url, "wb-key", workdir / "wb-auths7", data_dir=workdir)
    guard7.check()
    st7 = guard7.status()
    check("守护：探活遇到上游抖动不判账号掉线", st7["state"] == "online", st7)
    check("守护：上游抖动不触发刷新", not fake7.refresh_calls, fake7.refresh_calls)
    fake7.close()

    # 8) 探活节奏：probe_interval 内只打一次上游
    fake8 = FakeWb2api(probe_status=200, probe_body=json.dumps({"ok": True, "credits": 1}))
    fake8.status_payload = {"accounts": [{"uid": "u1", "nickname": "n1", "credits": 0,
                                          "disabled": False, "disabled_reason": ""}]}
    guard8 = wbguard.WorkBuddyGuard(fake8.base_url, "wb-key", workdir / "wb-auths8",
                                    data_dir=workdir, probe_interval=900)
    guard8.check()
    guard8.check()
    guard8.check()
    check("守护：探活按 probe_interval 节流（多次 check 只打一次上游）",
          len(fake8.probe_calls) == 1, fake8.probe_calls)
    check("守护：探活结论会留存到下一轮（面板不会退回「未探测」）",
          guard8.status()["accounts"] and guard8.status()["accounts"][0]["probe_ok"] is True,
          guard8.status()["accounts"])
    fake8.close()

    # 9) 上游拒绝凭证时回的是 HTML 拦截页，面板上不能糊一脸标签
    html = '<html><head><title>401 Authorization Required</title></head><body>openresty</body></html>'
    cleaned = wbguard._clean_message(html)
    check("守护：上游 HTML 拦截页被清理成一句人话",
          "<" not in cleaned and "401 Authorization Required" in cleaned, cleaned)
    check("守护：清理后的报文有长度上限", len(wbguard._clean_message("x" * 500)) <= 121,
          len(wbguard._clean_message("x" * 500)))

    # 10) 一个账号都没有时不能报「在线」：应该是「未登录」（no_account）
    fake10 = FakeWb2api()
    fake10.status_payload = {"accounts": []}
    guard10 = wbguard.WorkBuddyGuard(fake10.base_url, "wb-key", workdir / "wb-auths10", data_dir=workdir)
    check("守护：初始状态是未知（还没探测）", guard10.status()["state"] == "unknown", guard10.status())
    guard10.check()
    st10 = guard10.status()
    check("守护：没有账号时报「未登录」而不是「在线」", st10["state"] == "no_account", st10)
    check("守护：未登录时有可读提示", "扫码" in (st10.get("reason_text") or ""), st10.get("reason_text"))
    guard10.check()
    check("守护：空账号状态不重复刷时间线",
          len([e for e in guard10.status()["events"] if e["kind"] == "no_account"]) == 1,
          guard10.status()["events"])
    fake10.close()

    # 11) 刷新成功后必须清掉上一轮的「探活失败」缓存，否则下一轮又把刚救活的号判死
    fake11 = FakeWb2api(refresh_status=200, refresh_body=json.dumps({"ok": True, "uid": "u1"}),
                        probe_status=502,
                        probe_body=json.dumps({"ok": False, "code": "auth_rejected",
                                               "auth_failed": True, "message": "401"}))
    fake11.status_payload = {"accounts": [{"uid": "u1", "nickname": "n1", "credits": 0,
                                          "disabled": False, "disabled_reason": ""}]}
    guard11 = wbguard.WorkBuddyGuard(fake11.base_url, "wb-key", workdir / "wb-auths11", data_dir=workdir)
    guard11.check()                    # 第 1 次探活失败 → streak 1
    guard11._last_probe_ts = 0
    guard11.check()                    # 第 2 次探活失败 → streak 2 → 判掉线 → 刷新成功
    st11 = guard11.status()
    check("守护：两次探活失败后的刷新成功把账号救回来", st11["state"] == "online", st11)
    check("守护：刷新成功会清掉探活失败缓存（不再残留 streak=2）",
          bool(st11["accounts"]) and st11["accounts"][0]["probe_auth_streak"] == 0
          and st11["accounts"][0]["probe_auth_failed"] is False,
          st11["accounts"])
    # 下一轮应立刻补一次探活（_last_probe_ts 已归零），这次探活通过 → 恢复「探活正常」
    fake11.probe_status = 200
    fake11.probe_body = json.dumps({"ok": True, "uid": "u1", "credits": 55})
    guard11.check()
    st11b = guard11.status()
    check("守护：刷新成功后下一轮立刻补探活确认",
          bool(st11b["accounts"]) and st11b["accounts"][0]["probe_ok"] is True
          and st11b["accounts"][0]["credits"] == 55,
          st11b["accounts"])
    fake11.close()

    # 12) 登录页代理：/_p/<host> 只放行白名单主机（别成为任意站点的本地跳板）
    import http.client as _http_client
    from poolgate import loginproxy
    proxy, proxy_port = loginproxy.start(free_port())
    try:
        conn = _http_client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
        conn.request("GET", "/_p/evil.example/steal")
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        check("登录代理：白名单外主机被拒（404，不发起外连）",
              resp.status == 404 and b"not allowed" in body, (resp.status, body[:60]))
    finally:
        proxy.shutdown()
        proxy.server_close()


def check_admin_login_flow(workdir: Path, ports: dict) -> None:
    """统一登录：首次设置 → 登录 → 会话 → 退出；非 ASCII 凭据不能把请求打成 500。"""
    config = build_config(ports["auth"], ports, "auth-state.json",
                          {"refresh_seconds": 0, "models_refresh_seconds": 0})
    config["admin"] = {}      # 还没设置用户名密码，也没有旧管理口令
    proc, base, log_path, log = start_gateway(workdir, "auth", config)
    try:
        if not wait_ready(base, proc):
            check("统一登录：测试网关能启动", False, log_path)
            return
        status, body = jcall(base, "/admin/auth-state", method="GET")
        check("统一登录：首次打开知道还没设密码",
              status == 200 and body.get("password_set") is False, (status, body))

        status, body = jcall(base, "/admin/setup", body={"username": "管理员", "password": "123"})
        check("统一登录：密码太短被拒（400）", status == 400, (status, body))

        status, body = jcall(base, "/admin/setup",
                             body={"username": "管理员", "password": "test-pass-123"})
        check("统一登录：首次设置成功（支持中文用户名，201）",
              status == 201 and body.get("username") == "管理员", (status, body))

        status, body = jcall(base, "/admin/setup", body={"username": "x", "password": "test-pass-123"})
        check("统一登录：设置过了再设被拒（409）", status == 409, (status, body))

        status, body = jcall(base, "/admin/login", body={"username": "管理员", "password": "wrong-pass"})
        check("统一登录：密码错 401", status == 401, (status, body))

        status, body = jcall(base, "/admin/login",
                             body={"username": "另一个中文名", "password": "test-pass-123"})
        check("统一登录：非 ASCII 用户名输错也只回 401（不是 500）", status == 401, (status, body))

        status, body = jcall(base, "/admin/login",
                             body={"username": "管理员", "password": "test-pass-123"})
        token = body.get("token") if isinstance(body, dict) else None
        check("统一登录：用户名密码正确拿到会话 token",
              status == 200 and isinstance(token, str) and token.startswith("pgadm-"), (status, body))

        status, body = jcall(base, "/admin/session", method="GET", key=token)
        check("统一登录：会话 token 能访问管理接口", status == 200 and body.get("ok") is True, (status, body))

        status, _ = jcall(base, "/admin/logout", body={}, key=token)
        check("统一登录：退出登录 200", status == 200, status)
        status, _ = jcall(base, "/admin/session", method="GET", key=token)
        check("统一登录：退出后旧会话失效（403）", status == 403, status)
    finally:
        stop_gateway(proc, log)


class _FakeCheckin:
    """假签到服务：验证 /admin/checkin 代理 + 网关启动时的签到自动初始化。"""

    def __init__(self):
        self.autofill_calls: list[str] = []
        self.schedule_calls: list[dict] = []
        self.run_calls: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def _send(self, status, payload):
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _read_json(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    return json.loads(raw.decode("utf-8") or "{}")
                except Exception:
                    return {}

            def do_GET(self):
                if self.path.startswith("/api/accounts"):
                    self._send(200, {"items": [{"id": "wb-cn-01", "name": "主号",
                                                "platform": "workbuddy", "version": "cn",
                                                "enabled": True, "unsupported": False,
                                                "has_credential": False}]})
                elif self.path.startswith("/api/autofill"):
                    outer.autofill_calls.append(self.path)
                    self._send(200, {"ok": True, "identity": "测试号", "message": "已自动获取"})
                elif self.path.startswith("/api/schedule"):
                    self._send(200, {"enabled": False, "time": "10:20", "second_time": "15:00",
                                     "task_name": "CreditCheckinDaily",
                                     "task": {"supported": True, "registered": False}})
                elif self.path.startswith("/api/boom"):
                    self._send(500, {"ok": False, "error": "签到服务内部错误"})
                else:
                    self._send(404, {"error": "not found"})

            def do_POST(self):
                body = self._read_json()
                if self.path.startswith("/api/run"):
                    # 空对象 = 网关启动时的自动补跑；其它 = 代理测试的「参数不对」用例
                    if body == {}:
                        outer.run_calls.append(body)
                        self._send(200, {"ok": True, "message": "执行 0 项"})
                    else:
                        self._send(400, {"ok": False, "error": "参数不对"})
                elif self.path.startswith("/api/schedule"):
                    outer.schedule_calls.append(body)
                    self._send(200, {"ok": True, "message": "已注册"})
                else:
                    self._send(404, {"error": "not found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def check_checkin_proxy(workdir: Path, ports: dict) -> None:
    """签到代理：鉴权要过关，上游 4xx/5xx 要原样透传（不能被压成 200）。"""
    fake = _FakeCheckin()
    config = build_config(ports["cin"], ports, "cin-state.json",
                          {"refresh_seconds": 0, "models_refresh_seconds": 0})
    config["checkin"] = {"base_url": f"http://127.0.0.1:{fake.port}", "enabled": True}
    proc, base, log_path, log = start_gateway(workdir, "cin", config)
    try:
        if not wait_ready(base, proc):
            check("签到代理：测试网关能启动", False, log_path)
            return
        status, body = jcall(base, "/admin/checkin/api/accounts", method="GET")
        check("签到代理：未登录被拒（403）", status == 403, (status, body))

        status, body = jcall(base, "/admin/checkin/api/accounts", method="GET", key=ADMIN_TOKEN)
        check("签到代理：账号列表原样返回",
              status == 200 and len(body.get("items") or []) == 1, (status, body))

        status, body = jcall(base, "/admin/checkin/api/run", body={"platform": "trae"}, key=ADMIN_TOKEN)
        check("签到代理：上游 400 原样透传（不被压成 200）",
              status == 400 and body.get("ok") is False, (status, body))

        status, body = jcall(base, "/admin/checkin/api/boom", method="GET", key=ADMIN_TOKEN)
        check("签到代理：上游 500 原样透传", status == 500, (status, body))

        # ── 网关启动时的签到自动初始化（app._checkin_bootstrap）──
        deadline = time.time() + 20
        while time.time() < deadline and not (fake.autofill_calls and fake.schedule_calls and fake.run_calls):
            time.sleep(0.3)
        check("签到初始化：缺凭据的账号会被自动获取凭据（autofill）",
              any("platform=workbuddy" in p and "id=wb-cn-01" in p for p in fake.autofill_calls),
              fake.autofill_calls)
        install = [c for c in fake.schedule_calls if c.get("action") == "install"]
        check("签到初始化：会自动启用并注册每日定时（schedule install）",
              bool(install) and install[0].get("enabled") is True, fake.schedule_calls)
        check("签到初始化：启动后会补跑一次今日签到（run）",
              any(c == {} for c in fake.run_calls), fake.run_calls)
    finally:
        stop_gateway(proc, log)
        fake.close()


def check_checkin_binary(workdir: Path) -> None:
    """打包版：随包的 CreditCheckin.exe 落到 data\\checkin-bin 的固定路径再运行。"""
    from poolgate import launcher
    resources = workdir / "res-checkin"
    data = workdir / "data-checkin"
    src = resources / "services" / "checkin" / "CreditCheckin.exe"
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_bytes(b"MZ-old")
    got = launcher.ensure_checkin_binary(resources, data)
    check("主控：签到 exe 会复制到 data\\checkin-bin 的固定路径",
          got == data / "checkin-bin" / "CreditCheckin.exe" and got.is_file(), str(got))
    check("主控：固定路径的签到 exe 与随包内容一致", got.read_bytes() == b"MZ-old", got.stat().st_size)
    src.write_bytes(b"MZ-new-bigger")
    got2 = launcher.ensure_checkin_binary(resources, data)
    check("主控：随包签到 exe 升级后，固定副本会自动更新",
          got2.read_bytes() == b"MZ-new-bigger", got2.read_bytes()[:20])


def check_launcher_job(workdir: Path) -> None:
    """主控：Windows Job Object 挂进程 → 终止 → 子进程真的退出。"""
    from poolgate import launcher

    job = launcher.ProcessJob()
    created = job.create()
    if os.name != "nt":
        check("主控：非 Windows 平台降级为逐个结束子进程", not created)
        return
    check("主控：能在 Windows 上创建 Job Object", created)
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assigned = job.assign(proc.pid)
    check("主控：能把子进程挂进 Job Object", assigned)
    job.terminate(0)
    deadline = time.time() + 5
    while time.time() < deadline and proc.poll() is None:
        time.sleep(0.1)
    check("主控：终止 Job 后子进程真的退出", proc.poll() is not None, proc.poll())
    try:
        proc.kill()
    except Exception:
        pass
    job.close()


def check_packaging_assets() -> None:
    """打包产物必须带齐三个后端组件与 Trae 源码。"""
    from poolgate import launcher

    dist = ROOT / "dist"
    onedir = dist / "PoolGate"
    check("打包：目录式产物存在", (onedir / "PoolGate.exe").is_file(), str(onedir))
    internal = onedir / "_internal"
    check("打包：带上了 WorkBuddy 上游",
          (internal / "services" / "workbuddy" / "wb2api.exe").is_file())
    check("打包：带上了签到服务",
          (internal / "services" / "checkin" / "CreditCheckin.exe").is_file())
    check("打包：带上了 Trae 上游源码（不编译成 .pyc，避开杀软误报）",
          (internal / "trae_src" / "trae_proxy.py").is_file())
    onefile = dist / "onefile" / "PoolGate.exe"
    check("打包：单文件产物存在", onefile.is_file(), str(onefile))

def main() -> int:
    ports = {name: free_port() for name in ("trae", "workbuddy", "anth", "main", "ttl", "bg", "perf", "creds",
                                            "notify", "loose", "ns", "auth", "cin")}
    trae = start_fake("trae", "trae", TRAE_UPSTREAM_KEY, credits=100.0,
                      models=["trae-model", "shared-model"], port=ports["trae"])
    wb = start_fake("workbuddy", "workbuddy", WB_UPSTREAM_KEY, credits=300.0,
                    models=["wb-model", "shared-model"], port=ports["workbuddy"])
    anth = start_fake("anth", "anthropic", ANTH_UPSTREAM_KEY, credits=0.0,
                      models=["anth-model", "shared-model"], port=ports["anth"])
    capture = CaptureServer()
    smtp = FakeSmtp()

    workdir = Path(tempfile.mkdtemp(prefix="poolgate-selftest-"))
    base_pool = {"refresh_seconds": 0, "models_refresh_seconds": 0, "context_window_override": 1000000,
                 "strategy": "quota_first",
                 "failover_attempts": 2, "prefer_native": True, "quota_warn_ratio": 0.5,
                 "upstream_low_credits": 150,
                 "pricing": {"anth-model": {"prompt": 0.5, "completion": 0.5},
                             "default": {"prompt": 9.0, "completion": 9.0}}}
    gateways = []
    gw: dict = {}
    try:
        gw["main"] = start_gateway(workdir, "main", build_config(
            ports["main"], ports, "main-state.json", base_pool))
        gateways.append(gw["main"])
        gw["ttl"] = start_gateway(workdir, "ttl", build_config(
            ports["ttl"], ports, "ttl-state.json",
            {**base_pool, "refresh_seconds": 3600, "models_refresh_seconds": 3600}))
        gateways.append(gw["ttl"])
        gw["bg"] = start_gateway(workdir, "bg", build_config(
            ports["bg"], ports, "bg-state.json",
            {**base_pool, "refresh_seconds": 1, "models_refresh_seconds": 3600}))
        gateways.append(gw["bg"])
        perf_keys = [*KEYS,
                     {"name": "burst", "key": BURST_KEY, "rate_limit_per_minute": 2},
                     {"name": "single", "key": SINGLE_KEY, "max_concurrency": 1}]
        gw["perf"] = start_gateway(workdir, "perf", build_config(
            ports["perf"], ports, "perf-state.json",
            {**base_pool, "breaker_threshold": 2, "breaker_cooldown": 2.0},
            keys=perf_keys, limits={"max_concurrency": 4, "queue_timeout": 0.3}))
        gateways.append(gw["perf"])
        if sys.platform == "win32":
            creds_config = build_config(ports["creds"], ports, "creds-state.json", base_pool)
            creds_config["admin"] = {"token_dpapi": protect(ADMIN_TOKEN)}
            creds_config["upstreams"][0]["api_key"] = "env:TEST_TRAE_UPSTREAM_KEY"
            creds_config["upstreams"][1]["api_key"] = protect(WB_UPSTREAM_KEY)
            creds_config["upstreams"][2]["api_key"] = protect(ANTH_UPSTREAM_KEY)
            gw["creds"] = start_gateway(workdir, "creds", creds_config,
                                        extra_env={"TEST_TRAE_UPSTREAM_KEY": TRAE_UPSTREAM_KEY})
            gateways.append(gw["creds"])
        notify_config = build_config(ports["notify"], ports, "notify-state.json", base_pool)
        notify_config["notify"] = {
            "min_interval": 3600,
            "webhook": {"url": f"http://127.0.0.1:{capture.port}/hook", "headers": {"X-Test": "1"}},
            "feishu": {"url": f"http://127.0.0.1:{capture.port}/feishu"},
            "email": {"host": "127.0.0.1", "port": smtp.port,
                      "from": "poolgate@test.local", "to": ["ops@test.local"]},
        }
        gw["notify"] = start_gateway(workdir, "notify", notify_config)
        gateways.append(gw["notify"])
        for proc, base, log_path, _log in gateways:
            if not wait_ready(base, proc):
                print(f"网关没能启动（{log_path}）：")
                print(log_path.read_text(encoding="utf-8", errors="replace"))
                return 2
        main_base = gw["main"][1]
        check_pool_and_routing(main_base, trae, wb, anth)
        check_translation(main_base, trae, wb, anth)
        check_translation_extras(main_base, wb, anth)
        check_streaming_and_quota(main_base, workdir / "main-state.json")
        check_quota_details(main_base)
        check_refresh(gw["ttl"][1], gw["bg"][1], wb)
        check_ops(main_base, workdir)
        check_web_console(main_base, workdir, trae)
        check_model_match_modes(workdir, ports)
        check_model_namespace(workdir, ports, trae, wb)
        check_stability(gw["perf"][1], trae, wb)
        check_notify(gw["notify"][1], capture, smtp)
        check_notifier_dedupe(capture)
        check_protect_cli()
        check_secret_config_errors(workdir, ports)
        if sys.platform == "win32":
            check_credentials(gw["creds"][1])
        check_last_key_guard(gw["ttl"][1])
        check_last_upstream_guard(gw["ttl"][1])
        check_keygen()
        check_admin_login_flow(workdir, ports)
        check_checkin_proxy(workdir, ports)
        check_checkin_binary(workdir)
        check_workbuddy_guard(workdir)
        check_launcher_job(workdir)
        check_packaging_assets()
    finally:
        for proc, _base, _log_path, log in gateways:
            stop_gateway(proc, log)
        for server in (trae, wb, anth):
            server.shutdown()
        capture.close()
        smtp.close()

    failed = [name for name, ok, _ in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} 项通过")
    if failed:
        print(f"失败项：{failed}；现场保留在 {workdir}")
        return 1
    shutil.rmtree(workdir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
