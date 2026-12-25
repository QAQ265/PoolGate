"""python -m poolgate：按配置文件里的 listen 启动网关。

子命令：
  keygen               生成一对 key 与哈希
  protect <密文>       用 Windows DPAPI 加密一个凭据，输出可直接写进配置的 dpapi:... 串
"""
from __future__ import annotations

import sys

import uvicorn

from .config import load
from .keys import generate_key, hash_key
from .secret import SecretError, protect


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "keygen":
        key = generate_key()
        print(f"key:        {key}")
        print(f"key_sha256: {hash_key(key)}")
        return
    if len(sys.argv) > 1 and sys.argv[1] == "protect":
        if len(sys.argv) > 2:
            secret = sys.argv[2]
        elif not sys.stdin.isatty():
            secret = sys.stdin.readline().rstrip("\r\n")
        else:
            secret = ""
        if not secret:
            print("用法：python -m poolgate protect <要加密的内容>（或从标准输入传入）", file=sys.stderr)
            raise SystemExit(2)
        try:
            print(protect(secret))
        except SecretError as exc:
            print(f"加密失败：{exc}", file=sys.stderr)
            raise SystemExit(1)
        return
    if len(sys.argv) > 2 and sys.argv[1] == "--run-trae":
        # 子进程模式：跑 Trae 上游（源码随包分发，见 launcher.run_trae_upstream）
        from .launcher import run_trae_upstream
        raise SystemExit(run_trae_upstream(int(sys.argv[2])))
    if len(sys.argv) > 1 and sys.argv[1] == "--launch":
        # 主控模式：拉起后端服务 + 开面板，退出时把后台全部清掉
        from .launcher import run_launcher
        raise SystemExit(run_launcher())
    if getattr(sys, "frozen", False) and len(sys.argv) == 1:
        # 打包后的 EXE 双击即用：默认就是主控模式（不带参数时只跑网关是没意义的）
        from .launcher import run_launcher
        raise SystemExit(run_launcher())
    config = load()  # 先在这里校验，配置有问题时错误信息干净、不带一长串栈
    uvicorn.run("poolgate.app:app", host=config.host, port=config.port, log_level="info")


if __name__ == "__main__":
    main()
