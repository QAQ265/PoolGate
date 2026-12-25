# -*- mode: python ; coding: utf-8 -*-
"""PoolGate 主控 EXE 的打包脚本（目录式 / onedir）。

产物：dist\\PoolGate\\PoolGate.exe（外加 _internal 依赖目录）

随包组件与打包理由见 packaging_data.py 的说明。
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
    [],
    exclude_binaries=True,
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
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="PoolGate",
)