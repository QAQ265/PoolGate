r"""WorkBuddy 桌面端登录态 → wb2api auths 的单向镜像（免重复扫码 / 防 RT 冲突）。

背景：本机 WorkBuddy 桌面端（5.13.2）与 wb2api 共用同一个账号时，谁先 refresh
谁就轮换 refresh token；另一方的旧 RT 再刷新会被上游判重放并吊销整条会话
（12153 refresh_token revoked）。最稳的做法是**只让桌面端续期**，wb2api 只读
它写出的最新 accessToken / refreshToken —— 桌面端每次刷新都会更新
%USERPROFILE%\.workbuddy\auth\workbuddy-desktop.info（AES-256-GCM 信封），
这里借 WorkBuddy 自带 Electron 运行时解密，并原子写入 wb2api 的
auths/workbuddy-<uid>.json；wb2api 的 auths 目录监听会在 5 秒内热加载。
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import string
import subprocess
import sys
import tempfile
import time
from pathlib import Path

logger = logging.getLogger("poolgate.wbsync")

_HELPER_JS = r"""
'use strict';
const crypto = require('crypto');
const fs = require('fs');
function fail(reason){ process.stdout.write(JSON.stringify({ok:false,reason:reason})); process.exit(1); }
function obj(x){ return x && typeof x==='object' && !Array.isArray(x); }
function b64(v,len){
  if(typeof v!=='string') fail('INVALID_FORMAT');
  const b=Buffer.from(v,'base64');
  if(b.toString('base64')!==v || (len!==undefined && b.length!==len)) fail('INVALID_FORMAT');
  return b;
}
function decode(value){
  if(!obj(value) || Object.keys(value).sort().join(',')!=='$wbEncrypted,envelope' || value.$wbEncrypted!==1)
    fail('UNSUPPORTED_ENVELOPE');
  let env; try{ env=JSON.parse(Buffer.from(value.envelope,'base64').toString('utf8')); }
  catch(e){ fail('INVALID_FORMAT'); }
  if(!obj(env) || env.suite!==1 || Object.keys(env).sort().join(',')!=='authTag,ciphertext,keyId,nonce,suite')
    fail('UNSUPPORTED_ENVELOPE');
  return {keyId:env.keyId, nonce:b64(env.nonce,12), tag:b64(env.authTag,16), ciphertext:b64(env.ciphertext)};
}
function nativeStorage(){
  try{ const s=process._linkedBinding('electron_browser_workbuddy_storage');
       if(typeof s.loggerGet!=='function') fail('RUNTIME_UNAVAILABLE'); return s; }
  catch(e){ fail('RUNTIME_UNAVAILABLE'); }
}
function runtimeKey(){
  let payload; try{ payload=JSON.parse(nativeStorage().loggerGet()); }
  catch(e){ fail('RUNTIME_UNAVAILABLE'); }
  if(!obj(payload)||payload.version!==1) fail('RUNTIME_UNAVAILABLE');
  return crypto.createHash('sha256').update(payload.atRestSecretKey,'utf8').digest();
}
function aadOf(keyId){
  const lp=s=>{const b=Buffer.from(s,'utf8');const l=Buffer.alloc(4);l.writeUInt32BE(b.length);return Buffer.concat([l,b]);};
  return Buffer.concat([Buffer.from('WB-AAD\0','ascii'),Buffer.from([1]),lp('WBEV1'),lp('sym-v1'),
    Buffer.from([0,0,0,1]),lp(keyId),Buffer.from([2,0,0])]);
}
function openWith(value,key){
  const env=decode(value);
  if(crypto.createHash('sha256').update(key).digest('hex').slice(0,16)!==env.keyId) fail('KEY_MISMATCH');
  let plain;
  try{ const c=crypto.createDecipheriv('aes-256-gcm',key,env.nonce,{authTagLength:16});
       c.setAAD(aadOf(env.keyId)); c.setAuthTag(env.tag);
       plain=Buffer.concat([c.update(env.ciphertext),c.final()]); }
  catch(e){ fail('DECRYPT_FAILED'); }
  return plain;
}
function softText(value,key){
  try{
    if(!obj(value)||value.$wbEncrypted!==1||typeof value.envelope!=='string') return '';
    const env=JSON.parse(Buffer.from(value.envelope,'base64').toString('utf8'));
    if(!obj(env)||env.suite!==1) return '';
    const nonce=Buffer.from(env.nonce,'base64'),tag=Buffer.from(env.authTag,'base64'),
          ct=Buffer.from(env.ciphertext,'base64');
    const d=crypto.createDecipheriv('aes-256-gcm',key,nonce,{authTagLength:16});
    d.setAAD(aadOf(env.keyId)); d.setAuthTag(tag);
    const text=Buffer.concat([d.update(ct),d.final()]).toString('utf8');
    return text.replace(/[\u0000-\u001f\u007f]/g,'').trim().slice(0,120);
  }catch(e){ return ''; }
}
try{
  const p=__AUTH_PATH__;
  const data=JSON.parse(fs.readFileSync(p,'utf8'));
  const key=runtimeKey();
  const a=data.auth||{};
  const token=openWith(a.accessToken, key).toString('utf8');
  const refresh=openWith(a.refreshToken, key).toString('utf8');
  if(!token || !refresh || token.length>32768 || refresh.length>32768) fail('INVALID_FORMAT');
  const acc=data.account||{};
  const out={ok:true, token:token, refresh:refresh, uid:(acc.uid)||'',
             domain:a.domain||'', expiresAt:a.expiresAt||0,
             refreshExpiresAt:a.refreshExpiresAt||0,
             nickname:softText(acc.nickname,key), phone:softText(acc.phoneNumber,key)};
  process.stdout.write(JSON.stringify(out));
  process.exit(0);
}catch(e){ fail('DECRYPT_FAILED'); }
"""


def desktop_auth_candidates() -> list[Path]:
    env = os.environ.get("WORKBUDDY_DESKTOP_AUTH", "").strip()
    if env:
        return [Path(env)]
    home = Path.home()
    local = os.environ.get("LOCALAPPDATA") or str(home / "AppData" / "Local")
    return [
        home / ".workbuddy" / "auth" / "workbuddy-desktop.info",
        Path(local) / "CodeBuddyExtension" / "Data" / "Public" / "auth" / "workbuddy-desktop.info",
    ]


def find_desktop_auth() -> Path | None:
    files = [p for p in desktop_auth_candidates() if p.is_file()]
    if not files:
        return None
    return max(files, key=lambda p: p.stat().st_mtime)


def _drive_roots() -> list[Path]:
    roots = []
    for letter in string.ascii_uppercase:
        root = Path(letter + ":\\")
        try:
            if root.exists():
                roots.append(root)
        except OSError:
            continue
    return roots


def find_runtime() -> Path | None:
    """找 WorkBuddy 自带 Electron 运行时（找正在运行的进程路径，其次扫描安装目录）。"""
    env = os.environ.get("WORKBUDDY_EXE", "").strip()
    if env and Path(env).is_file():
        return Path(env)
    if sys.platform != "win32":
        return None
    proc_paths = []
    try:
        ps = ("$OutputEncoding=[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
              "Get-Process -Name 'WorkBuddy','WorkBuddy-app' -ErrorAction SilentlyContinue | "
              "ForEach-Object { $_.Path }")
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                           capture_output=True, timeout=10,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        for line in (r.stdout or b"").decode("utf-8", "replace").splitlines():
            p = Path(line.strip())
            if p.is_file() and "workbuddy" in p.name.lower():
                proc_paths.append(p)
    except Exception:
        pass
    # D:\workbuddy\WorkBuddy.exe 是启动器壳（不是 Electron 本体），不能跑 -e 脚本；
    # 必须选 WorkBuddy-app.exe（versions/<ver>/ 下的真正运行时）。
    for p in proc_paths:
        if p.name.lower() == "workbuddy-app.exe":
            return p
    for p in proc_paths:
        for base in (p.parent, p.parent.parent):
            try:
                for cand in base.glob("versions/*/WorkBuddy-app.exe"):
                    if cand.is_file():
                        return cand
            except OSError:
                pass
    for p in proc_paths:
        if p.name.lower() != "workbuddy.exe":
            return p
    local = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    for base in (Path(local) / "Programs" / "WorkBuddy", Path(local) / "WorkBuddy"):
        for name in ("WorkBuddy-app.exe", "WorkBuddy.exe"):
            if (base / name).is_file():
                return base / name
    # 盘符顶层目录（如 D:\workbuddy\versions\5.13.2\WorkBuddy-app.exe），只看前几层
    # 注意 D:\workbuddy\WorkBuddy.exe 只是启动器壳（几十 KB），必须优先找 WorkBuddy-app.exe。
    for root in _drive_roots():
        try:
            entries = list(root.iterdir())
        except OSError:
            continue
        for entry in entries:
            try:
                if not (entry.is_dir() and "workbuddy" in entry.name.lower()):
                    continue
            except OSError:
                continue
            for cand in sorted(entry.glob("versions/*/WorkBuddy-app.exe"), reverse=True):
                if cand.is_file():
                    return cand
            for dp, dn, fns in os.walk(entry):
                depth = len(Path(dp).parts) - len(entry.parts)
                if depth >= 4:
                    dn[:] = []
                if "WorkBuddy-app.exe" in fns:
                    return Path(dp) / "WorkBuddy-app.exe"
    return None


def decrypt_desktop_auth(path: Path, runtime: Path | None = None) -> dict:
    runtime = runtime or find_runtime()
    if runtime is None:
        raise RuntimeError("未找到 WorkBuddy 运行时，无法解密桌面端登录态")
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except Exception as exc:
        raise RuntimeError("读取桌面端登录态失败：%s" % exc)
    tmpdir = Path(tempfile.mkdtemp(prefix="wbsync-"))
    tmp = tmpdir / "auth.json"
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("NODE_", "ELECTRON_", "WORKBUDDY_"))}
    env["ELECTRON_RUN_AS_NODE"] = "1"
    script = _HELPER_JS.replace("__AUTH_PATH__", json.dumps(str(tmp)))
    try:
        proc = subprocess.run(
            [str(runtime), "-e", script], capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=25, env=env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    finally:
        try:
            tmp.unlink(missing_ok=True)
            tmpdir.rmdir()
        except Exception:
            pass
    try:
        reply = json.loads((proc.stdout or "").strip())
    except Exception:
        raise RuntimeError("解密运行时输出无法解析（exit=%s）" % proc.returncode)
    if not reply.get("ok"):
        raise RuntimeError("解密失败：%s" % reply.get("reason", "UNKNOWN"))
    return reply


_LAST = {"mtime": 0.0, "sig": ""}


def mirror_once(auth_dir: Path, *, force: bool = False) -> dict:
    """同步一次：桌面端登录态变化时，把最新 token 写进 wb2api auths。"""
    auth_dir = Path(auth_dir)
    src = find_desktop_auth()
    if src is None:
        return {"changed": False, "reason": "no_desktop_auth"}
    try:
        mtime = src.stat().st_mtime
    except OSError:
        return {"changed": False, "reason": "stat_failed"}
    if not force and mtime == _LAST["mtime"] and _LAST["sig"]:
        return {"changed": False, "reason": "unchanged"}
    reply = decrypt_desktop_auth(src)
    uid = str(reply.get("uid") or "").strip()
    if not uid or not reply.get("token") or not reply.get("refresh"):
        return {"changed": False, "reason": "incomplete"}
    allow = os.environ.get("POOLGATE_WBSYNC_UID", "").strip()
    if allow and uid != allow:
        return {"changed": False, "uid": uid, "reason": "uid_not_allowed"}
    sig = "|".join([uid, str(reply.get("token"))[:64], str(reply.get("refresh"))[:64]])
    if not force and sig == _LAST["sig"]:
        _LAST["mtime"] = mtime
        return {"changed": False, "reason": "same_tokens"}
    exp = int(reply.get("expiresAt") or 0)
    if exp > 10 ** 12:
        exp //= 1000
    doc = {
        "account": {"uid": uid, "nickname": reply.get("nickname") or "", "enterpriseId": ""},
        "auth": {
            "accessToken": reply["token"],
            "refreshToken": reply["refresh"],
            "expiresAt": exp,
            "domain": reply.get("domain") or "www.workbuddy.cn",
            "realm": "cn",
        },
    }
    auth_dir.mkdir(parents=True, exist_ok=True)
    dest = auth_dir / ("workbuddy-%s.json" % uid)
    changed = True
    try:
        if dest.is_file():
            cur = json.loads(dest.read_text(encoding="utf-8-sig"))
            ca = cur.get("auth") or {}
            if ca.get("accessToken") == reply["token"] and ca.get("refreshToken") == reply["refresh"]:
                changed = False
    except Exception:
        changed = True
    if changed:
        tmp = auth_dir / (".tmp-wbsync-" + dest.name)
        tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(tmp, dest)
        logger.info("wb2api 登录态已从 WorkBuddy 桌面端同步（uid=%s）", uid[:8])
    _LAST["mtime"] = mtime
    _LAST["sig"] = sig
    return {"changed": changed, "uid": uid, "reason": "ok"}


def _revive(wb_api_base: str, api_key: str, uid: str) -> None:
    """同步到新 token 后，调用 wb2api 的 revive 清掉历史 401 造成的禁用位。"""
    import urllib.request
    url = wb_api_base.rstrip("/") + "/admin/accounts/" + uid + "/revive"
    req = urllib.request.Request(url, data=b"", method="POST", headers={
        "Accept": "application/json",
        "Authorization": "Bearer " + (api_key or ""),
    })
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read()
        logger.info("已调用 wb2api revive 恢复账号 %s", uid[:8])
    except Exception as exc:
        logger.warning("调用 wb2api revive 失败：%s", str(exc)[:120])


async def sync_loop(auth_dir: Path, interval: float = 20.0,
                    wb_api_base: str = "", api_key: str = "") -> None:
    """后台循环：启动先同步一次，之后每 interval 秒检查桌面端登录态是否更新。"""
    first = True
    while True:
        try:
            result = await asyncio.to_thread(mirror_once, Path(auth_dir), force=first)
            if result.get("changed") and result.get("uid") and wb_api_base:
                await asyncio.to_thread(_revive, wb_api_base, api_key, str(result["uid"]))
        except Exception as exc:
            if first:
                logger.warning("WorkBuddy 桌面端登录态同步失败：%s", str(exc)[:160])
        first = False
        await asyncio.sleep(max(5.0, interval))
