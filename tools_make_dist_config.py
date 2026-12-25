"""生成打包目录里的配置。

打包后的目录结构与开发目录不同：
  开发：w&t\\config.json            + ..\\workbuddy2api\\auths
  打包：dist\\PoolGate\\config.json  + data\\workbuddy\\auths（相对路径，随包走）

所以这里读开发配置，改掉账号目录（改成相对路径），写到 dist 里；
首次运行时启动器会把现成安装的账号文件拷进 data\\ 对应位置。
"""
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "dist" / "PoolGate"

if not DIST.is_dir():
    raise SystemExit("dist\\PoolGate 不存在，先跑一遍 PyInstaller 构建")

raw = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
raw.setdefault("workbuddy", {})
raw["workbuddy"]["auth_dir"] = "data/workbuddy/auths"
raw["workbuddy"]["login_proxy_port"] = raw["workbuddy"].get("login_proxy_port", 8780)
raw["workbuddy"]["guard_enabled"] = raw["workbuddy"].get("guard_enabled", True)
raw["workbuddy"]["guard_interval"] = raw["workbuddy"].get("guard_interval", 60)
raw["workbuddy"]["probe_interval"] = raw["workbuddy"].get("probe_interval", 900)
(DIST / "config.json").write_text(json.dumps(raw, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

example = ROOT / "config.example.json"
if example.is_file():
    shutil.copy2(example, DIST / "config.example.json")

print("已生成", DIST / "config.json")
print("账号目录：", (DIST / "data" / "workbuddy" / "auths").resolve())