# -*- mode: python ; coding: utf-8 -*-
"""PoolGate 主控 EXE 的**单文件**打包脚本。

产物：dist\\PoolGate-onefile\\PoolGate.exe（单文件，双击即用）
与目录式（poolgate.spec）的区别：
  - 所有依赖与随包组件都塞进这一个 exe，启动时解到临时目录；
  - 因此 Trae 上游改成在主进程内跑线程（见 launcher.is_onefile）——
    再拉一个同样的 exe 当子进程就会重复解包一遍，启动慢一倍。
  - 账号凭据与用量账本放在 exe 同级的 data\\ 目录（持久化，不随临时目录消失）。
"""
import sys
from pathlib import Path

SPEC_DIR = Path(SPECPATH)
sys.path.insert(0, str(SPEC_DIR))
from packaging_data import HIDDEN_IMPORTS, EXCLUDES, build_datas  # noqa: E402

a = Analysis(
    [str(SPEC_DIR / "run_poolgate.py")],
    pathex=[str(SPEC_DIR)],
    binaries=[],
    datas=build_datas(SPEC_DIR),
    hiddenimports=HIDDEN_IMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDES,
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="PoolGate",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)