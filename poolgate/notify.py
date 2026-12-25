"""额度通知：webhook、飞书机器人、邮件。

发送放在后台线程，不阻塞请求；同一个告警标签在 min_interval 内只发一次（去抖）。
"""
from __future__ import annotations

import json
import logging
import queue
import smtplib
import threading
import time
import urllib.error
import urllib.request
from email.message import EmailMessage

from .config import NotifyConfig

logger = logging.getLogger("poolgate")


class Notifier:
    def __init__(self, config: NotifyConfig):
        self.config = config
        self._lock = threading.Lock()
        self._last_sent: dict[str, float] = {}
        self._queue: queue.Queue = queue.Queue(maxsize=100)
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if not self.config.enabled or self._thread is not None:
            return
        self._thread = threading.Thread(target=self._worker, name="poolgate-notify", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._thread is None:
            return
        self._queue.put(None)
        self._thread.join(timeout=2)
        self._thread = None

    def emit(self, tag: str, message: str) -> bool:
        """排队发一条告警（带去抖）。返回是否真的排进去了。"""
        if not self.config.enabled:
            return False
        now = time.monotonic()
        with self._lock:
            last = self._last_sent.get(tag)
            if last is not None and now - last < self.config.min_interval:
                return False
            self._last_sent[tag] = now
        self.start()
        try:
            self._queue.put_nowait((tag, message))
        except queue.Full:
            return False
        return True

    def send_now(self, tag: str, message: str) -> list[dict]:
        """同步发一条（管理接口测试用，不走队列也不去抖）。"""
        return self._deliver(tag, message)

    def _worker(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            tag, message = item
            try:
                self._deliver(tag, message)
            except Exception:  # noqa: BLE001 —— 后台线程不能因为一次发送失败就退出
                logger.exception("发送额度通知失败：%s", tag)

    def _deliver(self, tag: str, message: str) -> list[dict]:
        text = f"[PoolGate] {message}"
        results = []
        if self.config.webhook_url:
            results.append(self._send_webhook(tag, message))
        if self.config.feishu_url:
            results.append(self._send_feishu(text))
        if self.config.email_host:
            results.append(self._send_email(text))
        return results

    def _post_json(self, url: str, payload: dict, headers: dict | None = None) -> dict:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(url, data=body, method="POST")
        request.add_header("Content-Type", "application/json")
        for name, value in (headers or {}).items():
            request.add_header(name, value)
        try:
            with urllib.request.urlopen(request, timeout=self.config.timeout) as response:
                return {"ok": 200 <= response.status < 300, "status": response.status}
        except urllib.error.HTTPError as exc:
            return {"ok": False, "status": exc.code, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 —— 失败原因原样回给调用方
            return {"ok": False, "error": str(exc)}

    def _send_webhook(self, tag: str, message: str) -> dict:
        payload = {"tag": tag, "message": message, "text": f"[PoolGate] {message}",
                   "timestamp": int(time.time())}
        result = self._post_json(self.config.webhook_url, payload, self.config.webhook_headers)
        return {"channel": "webhook", **result}

    def _send_feishu(self, text: str) -> dict:
        payload = {"msg_type": "text", "content": {"text": text}}
        result = self._post_json(self.config.feishu_url, payload)
        return {"channel": "feishu", **result}

    def _send_email(self, text: str) -> dict:
        message = EmailMessage()
        message["Subject"] = "PoolGate 额度告警"
        message["From"] = self.config.email_from
        message["To"] = ", ".join(self.config.email_to)
        message.set_content(text)
        try:
            if self.config.email_ssl:
                client = smtplib.SMTP_SSL(self.config.email_host, self.config.email_port,
                                          timeout=self.config.timeout)
            else:
                client = smtplib.SMTP(self.config.email_host, self.config.email_port,
                                      timeout=self.config.timeout)
            with client:
                if self.config.email_starttls and not self.config.email_ssl:
                    client.starttls()
                if self.config.email_username:
                    client.login(self.config.email_username, self.config.email_password)
                client.send_message(message)
        except Exception as exc:  # noqa: BLE001
            return {"channel": "email", "ok": False, "error": str(exc)}
        return {"channel": "email", "ok": True}
