"""主控：拉起后端服务、打开面板、退出时把后台全部清干净。

用户的要求是「双击一个 EXE 就能用，关掉它后台什么都不留」。Windows 上做到这一点的
标准做法是 **Job Object**：

  1. 建一个 Job Object，给它设 ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``；
  2. 把所有子进程（Trae 上游 / wb2api / 签到服务）Assign 进这个 Job；
  3. 主进程退出时 Job 句柄被关闭，Windows **立刻**终止 Job 里的所有进程。

为什么不用「记 pid 再逐个 kill」：那个方案在主进程被任务管理器强杀、或者关窗口
时经常来不及执行，留下孤儿进程占着端口。Job Object 是内核层面的保证：主进程怎么
死都行，句柄一关，子进程连带被收走——这正好对上「关闭 EXE（或 CMD）直接把后台
什么的全部都清完」。

子进程一律用 ``CREATE_SUSPENDED`` 拉起：先挂进 Job 再放它跑，避免「子进程在挂进
Job 之前就自己 fork 出孙进程」的窗口期。

非 Windows 平台没有 Job Object，退化成「记 pid 逐个 kill」。
"""
from __future__ import annotations

import ctypes
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path

IS_WINDOWS = os.name == "nt"

# --- Windows 常量 ------------------------------------------------------------
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
PROCESS_TERMINATE = 0x0001
PROCESS_SET_QUOTA = 0x0100
CREATE_SUSPENDED = 0x00000004
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_NO_WINDOW = 0x08000000
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9


class _BasicLimitInformation(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _ExtendedLimitInformation(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimitInformation),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class ProcessJob:
    """Windows Job Object 封装：主进程一退出，Job 里的进程由系统统一收走。"""

    def __init__(self) -> None:
        self._handle = None
        self._kernel32 = None
        self.supported = False

    def create(self) -> bool:
        if not IS_WINDOWS:
            return False
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateJobObjectW.restype = ctypes.c_void_p
            k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
            k32.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int,
                                                   ctypes.c_void_p, ctypes.c_uint32]
            k32.SetInformationJobObject.restype = ctypes.c_int
            k32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            k32.AssignProcessToJobObject.restype = ctypes.c_int
            k32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            k32.TerminateJobObject.restype = ctypes.c_int
            k32.OpenProcess.restype = ctypes.c_void_p
            k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            k32.CloseHandle.restype = ctypes.c_int
            handle = k32.CreateJobObjectW(None, None)
            if not handle:
                return False
            info = _ExtendedLimitInformation()
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if not k32.SetInformationJobObject(handle, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                                               ctypes.byref(info), ctypes.sizeof(info)):
                k32.CloseHandle(ctypes.c_void_p(handle))
                return False
        except Exception:
            return False
        self._kernel32 = k32
        self._handle = ctypes.c_void_p(handle)
        self.supported = True
        return True

    def assign(self, pid: int) -> bool:
        """把一个已启动的进程挂进 Job。"""
        if not self.supported or self._handle is None:
            return False
        k32 = self._kernel32
        handle = k32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, pid)
        if not handle:
            return False
        try:
            ok = k32.AssignProcessToJobObject(self._handle, ctypes.c_void_p(handle))
            return bool(ok)
        finally:
            k32.CloseHandle(ctypes.c_void_p(handle))

    def terminate(self, exit_code: int = 0) -> None:
        """立刻终止 Job 里的所有进程（优雅退出的收尾）。"""
        if not self.supported or self._handle is None:
            return
        try:
            self._kernel32.TerminateJobObject(self._handle, exit_code)
        except Exception:
            pass

    def close(self) -> None:
        """关闭 Job 句柄 → 触发 KILL_ON_JOB_CLOSE → 剩余子进程被系统终止。"""
        if not self.supported or self._handle is None:
            return
        try:
            self._kernel32.CloseHandle(self._handle)
        except Exception:
            pass
        self._handle = None


def _resume_process(proc: subprocess.Popen) -> bool:
    """唤醒用 CREATE_SUSPENDED 拉起的进程。"""
    if not IS_WINDOWS:
        return True
    try:
        ntdll = ctypes.WinDLL("ntdll")
        ntdll.NtResumeProcess.argtypes = [ctypes.c_void_p]
        ntdll.NtResumeProcess.restype = ctypes.c_long
        return ntdll.NtResumeProcess(ctypes.c_void_p(int(proc._handle))) == 0
    except Exception:
        return False


@dataclass
class ServiceSpec:
    """一个后端服务的启动描述。"""

    name: str
    cmd: list[str]
    cwd: Path
    port: int
    env: dict = field(default_factory=dict)
    optional: bool = False
    ready_timeout: float = 90.0


@dataclass
class Service:
    spec: ServiceSpec
    proc: subprocess.Popen | None = None
    log_path: Path | None = None
    ready: bool = False
    error: str = ""

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None


def port_open(port: int, host: str = "127.0.0.1", timeout: float = 1.0) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


class Launcher:
    """拉起服务、等就绪、开面板、退出时清场。"""

    def __init__(self, specs: list[ServiceSpec], panel_port: int, log_dir: Path,
                 job: ProcessJob | None = None):
        self.specs = specs
        self.panel_port = panel_port
        self.log_dir = Path(log_dir)
        self.job = job
        self.services: list[Service] = []

    # ---------- 启动 ----------

    def start(self) -> list[Service]:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        for spec in self.specs:
            self.services.append(self._spawn(spec))
        return self.services

    def _spawn(self, spec: ServiceSpec) -> Service:
        service = Service(spec=spec)
        env = dict(os.environ)
        env.update({k: str(v) for k, v in spec.env.items()})
        env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
        log_path = self.log_dir / (spec.name + ".log")
        service.log_path = log_path
        flags = CREATE_NEW_PROCESS_GROUP if IS_WINDOWS else 0
        if IS_WINDOWS and spec.cmd[0].lower().endswith(".exe"):
            # 控制台程序不弹黑框（输出已经重定向到日志文件）
            flags |= CREATE_NO_WINDOW
        suspended = False
        try:
            handle = open(log_path, "ab", buffering=0)
        except OSError:
            handle = subprocess.DEVNULL
        try:
            proc = subprocess.Popen(
                spec.cmd, cwd=str(spec.cwd), env=env,
                stdin=subprocess.DEVNULL, stdout=handle, stderr=handle,
                creationflags=flags | (CREATE_SUSPENDED if IS_WINDOWS else 0),
            )
            suspended = True
            service.proc = proc
            if self.job is not None and self.job.supported:
                if not self.job.assign(proc.pid):
                    service.error = "挂进 Job Object 失败（退出时可能留残余进程）"
            if not _resume_process(proc):
                service.error = "唤醒子进程失败"
                suspended = False
        except FileNotFoundError as exc:
            service.error = "找不到可执行文件：%s" % exc
            return service
        except Exception as exc:
            service.error = "启动失败：%s" % exc
            return service
        finally:
            if hasattr(handle, "close"):
                try:
                    handle.close()
                except Exception:
                    pass
        if not suspended:
            # 没挂上 suspend 就已经跑起来了，补一次 Job 归属
            if self.job is not None and self.job.supported and service.proc is not None:
                self.job.assign(service.proc.pid)
        return service

    # ---------- 就绪 ----------

    def wait_ready(self, timeout: float = 90.0) -> bool:
        deadline = time.time() + timeout
        pending = list(self.services)
        while pending and time.time() < deadline:
            for service in list(pending):
                if not service.alive():
                    if not service.spec.optional:
                        service.error = service.error or "进程已退出（看 %s）" % service.log_path
                    pending.remove(service)
                    continue
                if port_open(service.spec.port):
                    service.ready = True
                    pending.remove(service)
            if pending:
                time.sleep(0.4)
        return all(s.ready or s.spec.optional for s in self.services)

    def open_panel(self, host: str = "127.0.0.1") -> bool:
        if os.environ.get("POOLGATE_NO_BROWSER"):
            return False
        url = "http://%s:%d/" % (host, self.panel_port)
        try:
            webbrowser.open(url, new=2)
            return True
        except Exception:
            return False

    # ---------- 收尾 ----------

    def stop(self) -> None:
        """先 Job 终止（连孙进程一起），再兜底逐个 kill。"""
        if self.job is not None and self.job.supported:
            self.job.terminate(0)
        for service in self.services:
            proc = service.proc
            if proc is None or proc.poll() is not None:
                continue
            try:
                proc.terminate()
            except Exception:
                pass
        deadline = time.time() + 5
        for service in self.services:
            proc = service.proc
            if proc is None:
                continue
            try:
                proc.wait(timeout=max(0.1, deadline - time.time()))
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass


# ---------- 运行时目录 ----------

def resource_root() -> Path:
    """只读资源目录：打包后是解包出来的临时目录，源码运行时是项目根。"""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass)
    return Path(__file__).resolve().parent.parent


def is_onefile() -> bool:
    """当前是不是 PyInstaller 单文件版（onefile）。

    单文件版每次启动都要把整包解到临时目录；如果再拉一个同样�� EXE 当子进程跑
    Trae 上游，就会**再解一遍**（几十 MB，启动慢一倍）。所以单文件版里 Trae 上游
    改成主进程内的线程，不再单独起进程。
    """
    meipass = getattr(sys, "_MEIPASS", None)
    if not meipass:
        return False
    return Path(meipass).name.upper().startswith("_MEI")


def app_root() -> Path:
    """程序所在目录：打包后是 EXE 所在目录，源码运行时是项目根。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def data_root() -> Path:
    """可写数据目录：POOLGATE_HOME 优先，其次 EXE 同级的 data。"""
    env = os.environ.get("POOLGATE_HOME")
    if env:
        return Path(env)
    return app_root() / "data"


def _python_exe() -> str:
    return sys.executable or "python"


def seed_dir(target: Path, source: Path, patterns: tuple[str, ...]) -> None:
    """首次运行时把现成安装里的数据拷进 EXE 的数据目录（只补缺的，不覆盖已有的）。"""
    if not source.is_dir():
        return
    target.mkdir(parents=True, exist_ok=True)
    for pattern in patterns:
        for item in source.glob(pattern):
            dest = target / item.name
            if dest.exists():
                continue
            try:
                if item.is_dir():
                    shutil.copytree(item, dest)
                else:
                    # 只拷内容不拷属性：源文件带「只读」时，拷出来的文件也只读，
                    # 之后上游要 rename 覆盖它就会报 WinError 5（拒绝访问）。
                    shutil.copyfile(item, dest)
                    try:
                        os.chmod(dest, 0o666)
                    except OSError:
                        pass
            except OSError:
                continue


# ---------- 主控入口 ----------

_STOP_EVENT = threading.Event()


def request_stop() -> None:
    """请求主控退出（面板上的「退出 PoolGate」按钮会调它）。"""
    _STOP_EVENT.set()


def stop_event() -> threading.Event:
    return _STOP_EVENT


def seed_from() -> Path:
    """首次运行时从哪份现成安装拷贝账号数据。

    依次找：环境变量 → EXE 同级的上一级 → 再上一级 → 默认的开发目录。
    找到含 workbuddy2api / trae2api-hub-main 的那个就用它。
    """
    env = os.environ.get("POOLGATE_SEED_DIR")
    candidates = []
    if env:
        candidates.append(Path(env))
    root = app_root()
    candidates.extend([root.parent, root.parent.parent, Path(r"D:\Everyday\apikey")])
    for candidate in candidates:
        if (candidate / "workbuddy2api").is_dir() or (candidate / "trae2api-hub-main").is_dir():
            return candidate
    return candidates[0]


def prepare_data_dir(data: Path, packaged: bool) -> None:
    """准备持久化数据目录：首次运行时把现成安装的账号文件搬过来。

    只补缺的（目标已存在就不覆盖），所以用户改过的凭据不会被重置。
    """
    data.mkdir(parents=True, exist_ok=True)
    if not packaged:
        return
    seed = seed_from()
    seed_dir(data / "workbuddy", seed / "workbuddy2api", ("config.json", "auths"))
    seed_dir(data / "trae", seed / "trae2api-hub-main", ("accounts",))
    # 签到服务不用搬数据：它打包后固定用 %LOCALAPPDATA%\CreditCheckin 作数据目录
    # （同一台机器同一个用户，签到凭据自然跟着走），面板里点「获取凭据」还能从
    # 本机客户端现场取。
    # 这些目录必须存在：wb2api 往 ./data/state.json 写状态、往 ./auths 放账号文件，
    # 目录不存在时它不会自己建（只会报错退出）。
    for sub in ("workbuddy/data", "workbuddy/auths", "trae/accounts", "trae/usage"):
        (data / sub).mkdir(parents=True, exist_ok=True)


def ensure_checkin_binary(resources: Path, data: Path) -> Path:
    """把随包的 CreditCheckin.exe 落到 data 下的固定位置再运行，返回该路径。

    为什么要这一步：签到服务会把「Windows 计划任务」的程序路径自动修正成它**自己**
    的 exe 路径。单文件版的解包目录是临时目录（_MEIxxxx），EXE 一退就被删——
    计划任务指到那里，第二天就再也跑不起来（实测踩过：任务被改成 _MEI 路径后失效）。
    复制到 data\\checkin-bin\\CreditCheckin.exe 后，不管从目录式还是单文件版启动，
    任务指向的都是同一个稳定路径；每次启动比对大小刷新副本（升级自动生效）。
    """
    src = resources / "services" / "checkin" / "CreditCheckin.exe"
    dest_dir = data / "checkin-bin"
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / "CreditCheckin.exe"
    need_copy = True
    try:
        need_copy = (not dest.is_file()) or dest.stat().st_size != src.stat().st_size
    except OSError:
        need_copy = True
    if not need_copy:
        return dest
    tmp = dest.with_name(dest.name + ".new")
    try:
        shutil.copyfile(src, tmp)
        try:
            os.chmod(tmp, 0o666)   # 去掉只读属性，之后 os.replace 才不被拒
        except OSError:
            pass
        os.replace(tmp, dest)
    except OSError:
        # 目标被占用（极少数：旧进程还没退干净）→ 先用随包的那份顶着，下次再更新
        return src if src.is_file() else dest
    return dest


def run_trae_upstream(port: int) -> int:
    """以子进程方式跑 Trae 上游（源码随包分发，不编译成 .pyc）。

    为什么用源码而不是给 Trae 上游单独打一个 exe：
      1) trae_qoder.py 里含 RSA 公钥 + 自定义 base64 字母表，**编译成 .pyc 会被
         杀软误报成 Backdoor/Meterpreter**（我们已经踩过一次，见 HANDOVER §7）。
         源码分发 + 不写 .pyc 就没有这个问题。
      2) 不用维护第二套 PyInstaller 配置，少一处构建漂移。

    启动方式：主控 EXE 用同一个可执行文件再跑一遍（--run-trae），所以它仍然是
    一个独立进程——上游崩了不会带走面板，退出时也照样被 Job Object 收走。
    """
    src = os.environ.get("POOLGATE_TRAE_SRC")
    if not src:
        print("缺少 POOLGATE_TRAE_SRC 环境变量", file=sys.stderr)
        return 2
    src = str(Path(src))
    if src not in sys.path:
        sys.path.insert(0, src)
    sys.dont_write_bytecode = True
    sys.argv = ["trae_proxy.py", "--port", str(port)]
    import trae_proxy
    trae_proxy.main()
    return 0


def run_trae_in_thread(src: str, port: int) -> None:
    """在主进程内跑 Trae 上游（单文件版用，避免子进程重复解包）。

    代价是上游的异常会带走面板，所以整个调用体包在 try 里；真崩了就在日志里留痕。
    """
    try:
        if src not in sys.path:
            sys.path.insert(0, src)
        sys.dont_write_bytecode = True
        sys.argv = ["trae_proxy.py", "--port", str(port)]
        import trae_proxy
        trae_proxy.main()
    except Exception as exc:  # 上游崩了不要连累面板
        print("[trae] Trae 上游异常退出：%s" % exc, file=sys.stderr, flush=True)


def run_launcher(config_path: str | None = None) -> int:
    """主控入口：拉起后端 → 起面板 → 开浏览器 → 等到被关掉为止。

    退出路径有两条：
      - 正常（Ctrl+C / 面板里的退出按钮 / 窗口关闭）：显式终止 Job + 逐个 kill；
      - 异常（任务管理器强杀）：进程一死，Job 句柄被系统关闭，
        KILL_ON_JOB_CLOSE 生效，后台服务照样被收走。
    """
    from .app import create_app
    from .config import load

    config = load(config_path)
    packaged = bool(getattr(sys, "frozen", False))
    resources = resource_root()
    data = data_root()
    prepare_data_dir(data, packaged)

    job = ProcessJob()
    if not job.create():
        print("[warn] Job Object 不可用，退出时改为逐个结束子进程", flush=True)
    log_dir = data / "logs"
    onefile = packaged and is_onefile()
    if onefile:
        # 单文件版：Trae 上游在主进程内跑线程（子进程会再解一遍整包，太慢）
        trae_home = data / "trae"
        (trae_home / "accounts").mkdir(parents=True, exist_ok=True)
        (trae_home / "usage").mkdir(parents=True, exist_ok=True)
        os.environ["TRAE_PROXY_HOME"] = str(trae_home)
        os.environ["TRAE_AGENT_V3_ALL"] = "1"
        threading.Thread(target=run_trae_in_thread,
                         args=(str(resources / "trae_src"), 8791),
                         name="trae-upstream", daemon=True).start()
    specs = build_services(resources, data, packaged, skip_trae=onefile)
    launcher = Launcher(specs, config.port, log_dir, job=job)

    print("PoolGate 主控启动中……", flush=True)
    launcher.start()
    launcher.wait_ready()
    if onefile:
        # Trae 上游跑在主进程内，这里单独等它的端口
        deadline = time.time() + 60
        while time.time() < deadline and not port_open(8791):
            time.sleep(0.3)
        print("  %-10s %-6s %s" % ("trae", "就绪" if port_open(8791) else "未就绪",
                                  "（主进程内运行）"), flush=True)
    for service in launcher.services:
        mark = "就绪" if service.ready else ("跳过" if service.spec.optional else "未就绪")
        print("  %-10s %-6s %s" % (service.spec.name, mark, service.log_path or ""), flush=True)

    import uvicorn
    panel = threading.Thread(
        target=lambda: uvicorn.run(create_app(config_path), host=config.host,
                                   port=config.port, log_level="warning"),
        name="poolgate-panel", daemon=True)
    panel.start()

    deadline = time.time() + 30
    while time.time() < deadline and not port_open(config.port, config.host):
        time.sleep(0.3)
    url = "http://%s:%d/" % (config.host, config.port)
    print("面板已就绪：%s" % url, flush=True)
    launcher.open_panel(config.host)

    try:
        while not _STOP_EVENT.is_set():
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n收到 Ctrl+C，正在收尾……", flush=True)
    finally:
        _STOP_EVENT.set()
        launcher.stop()
        job.close()
    print("后台已全部清理。", flush=True)
    return 0


def build_services(resources: Path, data: Path, packaged: bool,
                    skip_trae: bool = False) -> list[ServiceSpec]:
    """按当前布局拼出后端服务的启动命令。

    packaged=True 时用打包进 EXE 的组件；否则用开发目录里的现成程序
    （Trae 上游用当前解释器跑源码，方便开发调试）。
    skip_trae=True 表示 Trae 上游已经在主进程内起好了（单文件版）。
    """
    specs: list[ServiceSpec] = []

    # ---- Trae 上游 ----
    if skip_trae:
        pass
    elif packaged:
        exe = Path(sys.executable)
        trae_home = data / "trae"
        trae_home.mkdir(parents=True, exist_ok=True)
        specs.append(ServiceSpec(
            name="trae", cmd=[str(exe), "--run-trae", "8791"], cwd=trae_home, port=8791,
            env={"TRAE_PROXY_HOME": str(trae_home),
                 "TRAE_AGENT_V3_ALL": "1",
                 "POOLGATE_TRAE_SRC": str(resources / "trae_src")},
        ))
    else:
        dev = resources.parent / "trae2api-hub-main"
        specs.append(ServiceSpec(
            name="trae", cmd=[_python_exe(), "-B", "-m", "poolgate", "--run-trae", "8791"],
            cwd=resources, port=8791,
            env={"PYTHONDONTWRITEBYTECODE": "1",
                 "TRAE_AGENT_V3_ALL": "1",
                 "POOLGATE_TRAE_SRC": str(dev)},
        ))

    # ---- WorkBuddy 上游 ----
    if packaged:
        wb_dir = data / "workbuddy"
        wb_dir.mkdir(parents=True, exist_ok=True)
        exe = resources / "services" / "workbuddy" / "wb2api.exe"
        specs.append(ServiceSpec(
            name="workbuddy", cmd=[str(exe), "-config", "config.json"], cwd=wb_dir, port=7863,
        ))
    else:
        wb_dir = resources.parent / "workbuddy2api"
        specs.append(ServiceSpec(
            name="workbuddy", cmd=[str(wb_dir / "wb2api.exe"), "-config", "config.json"],
            cwd=wb_dir, port=7863,
        ))

    # ---- 签到服务 ----
    if packaged:
        ci_dir = data / "checkin"
        ci_dir.mkdir(parents=True, exist_ok=True)
        # 固定路径运行：签到服务会把计划任务指向自己所在路径，不能用单文件版的临时解包目录
        exe = ensure_checkin_binary(resources, data)
        specs.append(ServiceSpec(
            name="checkin", cmd=[str(exe), "web", "--port", "8765", "--no-browser"],
            cwd=ci_dir, port=8765,
        ))
    else:
        ci_dir = Path(r"D:\Everyday\credit\credit-checkin")
        specs.append(ServiceSpec(
            name="checkin",
            cmd=[str(ci_dir / "dist" / "CreditCheckin.exe"), "web", "--port", "8765", "--no-browser"],
            cwd=ci_dir, port=8765,
        ))
    return specs