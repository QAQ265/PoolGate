"""生成打包目录里的配置。

开发目录与打包目录布局不同：这里读开发配置写到 dist，
首次运行时启动器会把现成的 Trae 账号文件拷进 data/trae 对应位置。
"""
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "dist" / "PoolGate"

if not DIST.is_dir():
    raise SystemExit("dist PoolGate 目录不存在，先跑一遍 PyInstaller 构建")

raw = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
raw.pop("workbuddy", None)
(DIST / "config.json").write_text(json.dumps(raw, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

example = ROOT / "config.example.json"
if example.is_file():
    shutil.copy2(example, DIST / "config.example.json")

print("已生成", DIST / "config.json")
