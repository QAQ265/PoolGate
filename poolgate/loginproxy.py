"""WorkBuddy 登录页的本地代理（从 workbuddy2api/login-proxy.py 移植成模块）。

为什么要它：登录页的静态资源在 assets.workbuddy.cn（腾讯云 CDN），个别网络下连不上；
页面脚本又要请求 oauth2.account.tencent.com 等绝对地址域名，页面 origin 是
http://127.0.0.1:<端口> 时跨源被 CORS 拦掉，页面显示「网络连接失败」。

移植成模块而不是另开进程的理由：主控 EXE 退出时要「后台全部清完」，多一个进程就多
一份要回收的东西；放进 PoolGate 进程内后，它随主进程一起生死。

用法（在 PoolGate 进程内）：
    server, port = loginproxy.start(8780)
    # 然后让用户打开 http://127.0.0.1:<port>/login/?platform=CLI&state=<state>
"""
from __future__ import annotations

import gzip
import http.client
import http.server
import socketserver
import ssl
import sys
import zlib

TARGET = "www.codebuddy.cn"
SITE_ORIGIN = "https://www.codebuddy.cn"
# 需要改写到本代理的绝对地址域名（腾讯账号 / 登录服务）。
ACCOUNT_HOSTS = ("oauth2.account.tencent.com", "api.account.tencent.com")
# 代理只允许去这些主机：本机任何网页都能访问 http://127.0.0.1:8780，
# 不设白名单就等同于一个「任意 HTTPS 站点」的本地跳板（SSRF）。
ALLOWED_HOSTS = (TARGET,) + ACCOUNT_HOSTS
# 请求路径前缀：/_p/<host>/<rest> → https://<host>/<rest>
PROXY_PREFIX = "/_p/"

REPLACE_PAIRS = [
    (b"//assets.workbuddy.cn", b"https://www.codebuddy.cn"),
    (b"assets.workbuddy.cn", b"www.codebuddy.cn"),
]
TEXT_TYPES = ("text/", "application/javascript", "application/json", "application/xml", "image/svg")


def local_base(port: int) -> str:
    return "http://127.0.0.1:%d" % port


def rewrite_body(data: bytes, port: int) -> bytes:
    """把响应体里的绝对地址改成走本代理的本地地址。"""
    base = local_base(port).encode()
    for host in ACCOUNT_HOSTS:
        h = host.encode()
        for scheme in (b"https://", b"http://"):
            data = data.replace(scheme + h, base + PROXY_PREFIX.encode() + h)
        data = data.replace(b"//" + h, base + PROXY_PREFIX.encode() + h)
    data = data.replace(b"https://" + TARGET.encode(), base)
    data = data.replace(b"http://" + TARGET.encode(), base)
    data = data.replace(b"//" + TARGET.encode(), base)
    return data


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # 静默：默认实现会往 stderr 刷屏
        pass

    def _plain(self, status: int, text: str) -> None:
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _origin_pairs(self):
        port = self.server.server_address[1]
        local_http = ("http://127.0.0.1:%d" % port).encode()
        local_enc = local_http.replace(b":", b"%3A").replace(b"/", b"%2F")
        local_json = local_http.replace(b"/", b"\\/")
        return [
            (local_enc, b"https%3A%2F%2Fwww.codebuddy.cn"),
            (local_http, b"https://www.codebuddy.cn"),
            (local_json, b"https:\\/\\/www.codebuddy.cn"),
        ]

    def _rewrite_origin(self, data):
        """把请求里出现的本地 origin 换回官网 origin。"""
        for a, b in self._origin_pairs():
            if a in data:
                data = data.replace(a, b)
        return data

    def _split_target(self, path):
        """返回 (host, path)。/_p/<host>/<rest> → (host, /<rest>)，否则 (TARGET, path)。

        host 必须命中 ALLOWED_HOSTS；不命中的返回 (None, None)，由调用方回 404。
        """
        if path.startswith(PROXY_PREFIX):
            rest = path[len(PROXY_PREFIX):]
            host, _, tail = rest.partition("/")
            if host:
                if host.lower() in ALLOWED_HOSTS:
                    return host, "/" + tail
                return None, None
            return TARGET, "/" + tail
        return TARGET, path

    def _proxy(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        port = self.server.server_address[1]
        raw_path = self._rewrite_origin(self.path.encode("utf-8")).decode("utf-8")
        host, path = self._split_target(raw_path)
        if host is None:
            self._plain(404, "proxy host not allowed")
            return
        if body:
            body = self._rewrite_origin(body)
        conn = http.client.HTTPSConnection(host, 443, timeout=30, context=ssl.create_default_context())
        headers = {}
        for k, v in self.headers.items():
            if k.lower() in ("host", "accept-encoding", "connection", "proxy-connection", "content-length"):
                continue
            headers[k] = v
        headers["Accept-Encoding"] = "identity"
        headers["Host"] = host
        # 本地 origin 换成官网 origin，避免上游按 Origin / Referer 拒绝
        local = local_base(port)
        for k in list(headers):
            if k.lower() in ("origin", "referer"):
                headers[k] = headers[k].replace(local, SITE_ORIGIN)
        try:
            conn.request(self.command, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
        except Exception as exc:  # 上游连不上：502，原样告诉浏览器
            self._plain(502, "upstream error: %s" % exc)
            return
        ctype = (resp.getheader("Content-Type") or "").lower()
        out = raw
        if any(t in ctype for t in TEXT_TYPES) or not ctype:
            if resp.getheader("Content-Encoding") == "gzip":
                try:
                    out = gzip.decompress(out)
                except Exception:
                    pass
            elif resp.getheader("Content-Encoding") == "deflate":
                try:
                    out = zlib.decompress(out)
                except Exception:
                    pass
            for a, b in REPLACE_PAIRS:
                if a in out:
                    out = out.replace(a, b)
            out = rewrite_body(out, port)
        self.send_response(resp.status)
        for k, v in resp.getheaders():
            lk = k.lower()
            if lk in ("transfer-encoding", "content-length", "content-encoding", "connection", "keep-alive",
                      "content-security-policy", "strict-transport-security"):
                continue
            if lk == "location":
                v = v.replace("//assets.workbuddy.cn", "https://www.codebuddy.cn").replace(
                    "assets.workbuddy.cn", "www.codebuddy.cn")
                for host in ACCOUNT_HOSTS:
                    v = v.replace("https://" + host, "%s/_p/%s" % (local_base(port), host))
                    v = v.replace("http://" + host, "%s/_p/%s" % (local_base(port), host))
                v = v.replace("https://" + TARGET, local_base(port)).replace(
                    "http://" + TARGET, local_base(port))
            if lk == "set-cookie":
                v = v.replace("Domain=.codebuddy.cn", "").replace("Domain=codebuddy.cn", "")
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = _proxy
    do_POST = _proxy
    do_PUT = _proxy
    do_DELETE = _proxy
    do_PATCH = _proxy
    do_OPTIONS = _proxy
    do_HEAD = _proxy


class ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start(port: int = 8780, tries: int = 20) -> tuple[ThreadingServer, int]:
    """启动登录页代理，返回 (server, 实际监听端口)。

    端口被占时自动往后找（最多 tries 个）：同机可能已经有独立的 login-proxy.py 在跑，
    这时不该让整个网关起不来。
    """
    last: Exception | None = None
    for offset in range(max(1, tries)):
        candidate = port + offset
        try:
            srv = ThreadingServer(("127.0.0.1", candidate), Handler)
        except OSError as exc:
            last = exc
            continue
        import threading
        threading.Thread(target=srv.serve_forever, name="wb-login-proxy", daemon=True).start()
        return srv, candidate
    raise OSError("登录页代理端口 %d 起不来：%s" % (port, last))


if __name__ == "__main__":  # 手动调试用
    srv, actual = start(int(sys.argv[1]) if len(sys.argv) > 1 else 8780)
    print("login proxy on 127.0.0.1:%d -> https://%s" % (actual, TARGET), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass