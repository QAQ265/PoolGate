"""PyInstaller 打包用的数据清单（目录式与单文件版共用）。

随包带上的组件：
  services\\workbuddy\\wb2api.exe      WorkBuddy 上游（Go 二进制，直接拷贝）
  services\\checkin\\CreditCheckin.exe  每日签到服务（直接拷贝）
  trae_src\\                            Trae 上游的**源码**与静态资源

为什么 Trae 上游发源码而不是单独打一个 exe：
  trae_qoder.py 里含 RSA 公钥 + 自定义 base64 字母表，编译成 .pyc 会被杀软
  误报成 Backdoor/Meterpreter（已踩过，见 HANDOVER §7）。源码分发 + 不写 .pyc
  就绕开了这个坑，也省掉第二套 PyInstaller 配置。
  运行期通过 TRAE_PROXY_HOME 把「账号凭据 + 用量账本」放到可持久化目录，
  静态资源（模型目录 / i18n / 看板页面）仍从打包目录读。
"""
from pathlib import Path


def build_datas(spec_dir: Path) -> list:
    """返回 PyInstaller datas 列表。spec_dir 是 .spec 文件所在目录。"""
    root = spec_dir.parent
    trae_src = root / "trae2api-hub-main"
    wb_src = root / "workbuddy2api"
    ci_exe = Path(r"D:\Everyday\credit\credit-checkin\dist\CreditCheckin.exe")

    datas = [
        (str(spec_dir / "poolgate" / "web"), "poolgate/web"),
        (str(spec_dir / "poolgate" / "translate"), "poolgate/translate"),
    ]
    if wb_src.joinpath("wb2api.exe").is_file():
        datas.append((str(wb_src / "wb2api.exe"), "services/workbuddy"))
    if ci_exe.is_file():
        datas.append((str(ci_exe), "services/checkin"))

    for py in sorted(trae_src.glob("trae_*.py")):
        datas.append((str(py), "trae_src"))
    for name in ("trae_catalog_cn.json", "trae_catalog_intl.json"):
        if (trae_src / name).is_file():
            datas.append((str(trae_src / name), "trae_src"))
    for folder in ("i18n", "pricing", "tools"):
        if (trae_src / folder).is_dir():
            datas.append((str(trae_src / folder), "trae_src/" + folder))
    for name in ("dashboard.html", "dashboard-v3.css", "dashboard-v3.js", "dashboard-charts.js"):
        if (trae_src / name).is_file():
            datas.append((str(trae_src / name), "trae_src"))
    return datas


HIDDEN_IMPORTS = [
    "uvicorn.logging",
    "uvicorn.loops.auto",
    "uvicorn.loops.asyncio",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan.on",
    "uvicorn.lifespan.off",
]

EXCLUDES = ["tkinter", "matplotlib", "numpy", "PIL", "pytest", "IPython", "playwright"]