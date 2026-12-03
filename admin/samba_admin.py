#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Safe interactive administrator for a standalone Samba tdbsam server."""

import argparse
import ipaddress
import configparser
import datetime as dt
import fcntl
import getpass
import grp
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unicodedata
from pathlib import Path

BASE = Path(__file__).resolve().parent
CONFIG_FILE = BASE / "config.json"
LOCK_FILE = BASE / ".manager.lock"
FORBIDDEN_SYSTEM_PREFIXES = (
    "/bin", "/sbin", "/lib", "/lib64", "/usr", "/etc", "/boot",
    "/dev", "/proc", "/sys", "/run", "/root", "/home", "/tmp",
    "/var/tmp", "/lost+found",
)


def validate_non_root_dir(raw_path, label="目录"):
    # 校验目录路径：禁止直接使用 /、根下一级目录及系统敏感目录
    text = str(raw_path or "").strip()
    if not text or not text.startswith("/"):
        return False, f"{label}必须是绝对路径（以 / 开头）"
    if any(ord(ch) < 32 for ch in text):
        return False, f"{label}不能包含控制字符"
    raw_parts = [seg for seg in text.split("/") if seg]
    if "." in raw_parts or ".." in raw_parts:
        return False, f"{label}不能包含 . 或 .."
    norm = os.path.normpath(text)
    if norm == "/":
        return False, f"禁止直接使用根目录 (/) 作为{label}"
    parts = [seg for seg in norm.split("/") if seg]
    if len(parts) < 2:
        return (
            False,
            f"请勿在根目录 (/) 下直接使用一级目录 ({norm})，请使用二级及以上目录（如 /srv/smbdata 或 /opt/samba-selfservice）",
        )
    for prefix in FORBIDDEN_SYSTEM_PREFIXES:
        if norm == prefix or norm.startswith(prefix + "/"):
            return False, f"请勿将{label}放在系统或受保护目录 ({prefix}) 下"
    return True, norm
USERNAME_RE = re.compile(r"^[a-z_][a-z0-9._-]{0,31}$")
GROUP_RE = re.compile(r"^[a-z_][a-z0-9._-]{0,31}$")
SHARE_RE = re.compile(r"^[^/\\\[\]\x00-\x1f]{1,80}$")
RESERVED_SHARES = {"global", "homes", "printers", "print$", "ipc$"}


def load_config():
    with CONFIG_FILE.open("r", encoding="utf-8") as f:
        return json.load(f)


CFG = load_config()
SHARE_ROOT = Path(CFG["share_root"]).resolve()
SMB_CONF = Path(CFG["smb_conf"])
MANAGED_CONF = Path(CFG["managed_conf"])
PORTAL_USERS = Path(CFG["portal_users"])
BACKUP_DIR = Path(CFG["backup_dir"])
AUDIT_LOG = Path(CFG["audit_log"])
PROTECTED_USERS = set(CFG.get("protected_users", []))
PROTECTED_GROUPS = set(CFG.get("protected_groups", []))
DEFAULT_RECYCLE_RETENTION_DAYS = 90


def now():
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def stamp():
    return dt.datetime.now().strftime("%Y%m%d-%H%M%S")


def audit(action, result="OK", detail=""):
    AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
    safe = str(detail).replace("\n", " ").replace("\r", " ")
    with AUDIT_LOG.open("a", encoding="utf-8") as f:
        f.write(f"{now()} uid={os.geteuid()} action={action} result={result} detail={safe}\n")
    os.chmod(AUDIT_LOG, 0o600)


def run(args, input_text=None, check=False, timeout=30, env=None):
    p = subprocess.run(
        [str(x) for x in args],
        input=input_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
        env=env,
    )
    if check and p.returncode:
        raise RuntimeError(f"command failed ({p.returncode}): {args[0]}: {p.stdout.strip()}")
    return p


def display_width(value):
    """Return terminal column width, treating CJK wide characters as two cells."""
    width = 0
    for ch in str(value):
        if unicodedata.combining(ch):
            continue
        width += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return width


def clip_cell(value, limit):
    value = str(value if value not in (None, "") else "—")
    if display_width(value) <= limit:
        return value
    if limit <= 1:
        return "…"[:limit]
    out = []
    used = 0
    for ch in value:
        w = 0 if unicodedata.combining(ch) else (2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1)
        if used + w > limit - 1:
            break
        out.append(ch)
        used += w
    return "".join(out) + "…"


def pad_cell(value, width, right=False):
    value = clip_cell(value, width)
    spaces = max(0, width - display_width(value))
    return (" " * spaces + value) if right else (value + " " * spaces)


def print_table(headers, rows, max_widths=None, right_columns=None):
    """Render a CJK-aware bordered table without third-party dependencies."""
    right_columns = set(right_columns or [])
    rows = [[str(x if x not in (None, "") else "—") for x in row] for row in rows]
    count = len(headers)
    max_widths = list(max_widths or [40] * count)
    widths = []
    for i, header in enumerate(headers):
        values = [str(header)] + [row[i] for row in rows]
        widths.append(min(max(display_width(v) for v in values), max_widths[i]))
    top = "┌" + "┬".join("─" * (w + 2) for w in widths) + "┐"
    middle = "├" + "┼".join("─" * (w + 2) for w in widths) + "┤"
    bottom = "└" + "┴".join("─" * (w + 2) for w in widths) + "┘"
    print(top)
    print("│ " + " │ ".join(pad_cell(headers[i], widths[i], i in right_columns) for i in range(count)) + " │")
    print(middle)
    for row in rows:
        print("│ " + " │ ".join(pad_cell(row[i], widths[i], i in right_columns) for i in range(count)) + " │")
    print(bottom)


def require_root():
    if os.geteuid() != 0:
        raise SystemExit("必须以 root 运行。")


def confirm_exact(prompt, expected):
    print(prompt)
    return input(f"请输入 {expected} 确认：").strip() == expected


def valid_user(name):
    return bool(USERNAME_RE.fullmatch(name or "")) and name not in PROTECTED_USERS


def valid_group(name):
    return bool(GROUP_RE.fullmatch(name or "")) and name not in PROTECTED_GROUPS


def get_user(name):
    try:
        return pwd.getpwnam(name)
    except KeyError:
        return None


def get_group(name):
    try:
        return grp.getgrnam(name)
    except KeyError:
        return None


def samba_accounts():
    """Return Samba account metadata including disable/lock flags."""
    result = {}
    p = run(["/usr/bin/pdbedit", "-L", "-v"])
    current = None
    if p.returncode == 0:
        for raw in p.stdout.splitlines():
            if ":" not in raw:
                continue
            key, value = [x.strip() for x in raw.split(":", 1)]
            key_lower = key.lower()
            if key_lower == "unix username":
                current = value
                result.setdefault(current, {"full_name": "", "flags": ""})
            elif current and key_lower == "full name":
                result[current]["full_name"] = value
            elif current and key_lower == "account flags":
                result[current]["flags"] = value.strip("[] ")
    if result:
        return result
    p = run(["/usr/bin/pdbedit", "-L"])
    if p.returncode:
        return result
    for line in p.stdout.splitlines():
        parts = line.split(":", 2)
        if parts:
            result[parts[0]] = {
                "full_name": parts[2] if len(parts) > 2 else "",
                "flags": "",
            }
    return result


def samba_users():
    return {name: data.get("full_name", "") for name, data in samba_accounts().items()}


def referenced_users():
    users = set()
    for raw in all_smb_text().splitlines():
        if "=" not in raw:
            continue
        key, value = [x.strip().lower() for x in raw.split("=", 1)]
        if key not in ("valid users", "read list", "write list", "admin users"):
            continue
        for token in re.split(r"[\s,]+", value):
            token = token.strip().strip('"').strip("'")
            if not token or token.startswith(("@", "+", "%")):
                continue
            if USERNAME_RE.fullmatch(token):
                users.add(token)
    return users


def departed_users():
    """Return users successfully processed by this manager's departure workflow."""
    names = set()
    if not AUDIT_LOG.exists():
        return names
    try:
        lines = AUDIT_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return names
    for line in lines:
        if "action=user-retire" not in line or "result=OK" not in line:
            continue
        match = re.search(r"\buser=([a-z_][a-z0-9._-]{0,31})\b", line)
        if match:
            names.add(match.group(1))
    return names


def business_user_names(accounts=None, portal_users=None):
    accounts = accounts if accounts is not None else samba_accounts()
    portal_users = portal_users if portal_users is not None else portal_map().get("users", {})
    names = set(accounts) | set(portal_users or {}) | referenced_users()
    for name in departed_users():
        if get_user(name) or name in names:
            names.add(name)
    return names


def account_status(username, accounts, departed=None, portal_users=None):
    account = accounts.get(username)
    linux_user = get_user(username)
    departed = departed if departed is not None else departed_users()
    portal_users = portal_users if portal_users is not None else portal_map().get("users", {})
    info = portal_users.get(username, {}) if isinstance(portal_users, dict) else {}
    info = info if isinstance(info, dict) else {}
    if account and not linux_user:
        return "异常：缺少Linux账号"
    if not account and info.get("linux_deleted"):
        return "账号已删除"
    if not account and username in departed:
        return "已离职"
    if not account and info.get("samba_removed"):
        return "已删除Samba登录"
    if not account:
        return "未创建Samba账号"
    flags = account.get("flags", "").upper()
    if "D" in flags:
        return "已停用"
    if "L" in flags:
        return "已锁定"
    return "正常"


def portal_map():
    try:
        data = json.loads(PORTAL_USERS.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("users"), dict):
            return data
    except Exception:
        pass
    return {"users": {}}


def save_portal_map(data):
    PORTAL_USERS.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".users.", dir=str(PORTAL_USERS.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, PORTAL_USERS)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def mark_samba_removed(username, account=None):
    """Keep a durable inventory record after deleting only the Samba credential."""
    data = portal_map()
    users = data.setdefault("users", {})
    current = users.get(username, {})
    current = dict(current) if isinstance(current, dict) else {}
    account = account if isinstance(account, dict) else {}
    current["full_name"] = current.get("full_name") or account.get("full_name") or username
    current["email"] = current.get("email") or ""
    current["samba_removed"] = True
    current["samba_removed_at"] = now()
    users[username] = current
    save_portal_map(data)
    return current



def reserved_user_uid(username):
    info = portal_map().get("users", {}).get(username, {})
    return isinstance(info, dict) and (info.get("linux_deleted") or info.get("linux_uid_before_delete") is not None)


def available_business_uid():
    limits = {"UID_MIN": 1000, "UID_MAX": 60000}
    for line in Path("/etc/login.defs").read_text().splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in limits:
            limits[parts[0]] = int(parts[1])
    used = {u.pw_uid for u in pwd.getpwall()}
    for info in portal_map().get("users", {}).values():
        if isinstance(info, dict) and isinstance(info.get("linux_uid_before_delete"), int):
            used.add(info["linux_uid_before_delete"])
    for uid in range(limits["UID_MIN"], limits["UID_MAX"] + 1):
        if uid not in used:
            return uid
    raise RuntimeError("没有未使用且未保留的 UID")


def remember_linux_identity(username, uid, deleted=False):
    data = portal_map()
    users = data.setdefault("users", {})
    old = users.get(username, {})
    info = dict(old) if isinstance(old, dict) else {}
    info.setdefault("full_name", username)
    info.setdefault("email", "")
    info["samba_removed"] = True
    info["linux_uid_before_delete"] = uid
    if deleted:
        info["linux_deleted"] = True
        info["linux_deleted_at"] = now()
    users[username] = info
    save_portal_map(data)


def snapshot(reason):
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(BACKUP_DIR, 0o700)
    out = BACKUP_DIR / f"{stamp()}-{re.sub(r'[^a-zA-Z0-9_.-]+', '_', reason)[:48]}"
    out.mkdir(mode=0o700)
    for src in [SMB_CONF, MANAGED_CONF, Path("/etc/passwd"), Path("/etc/shadow"),
                Path("/etc/group"), Path("/etc/gshadow"), PORTAL_USERS, PORTAL_USERS.parent / "group_notes.json",
                Path("/var/lib/samba/private/passdb.tdb")]:
        if src.exists():
            dst = out / src.name
            shutil.copy2(src, dst)
            os.chmod(dst, 0o600)
    users = run(["/usr/bin/pdbedit", "-L"]).stdout
    (out / "pdbedit-L.txt").write_text(users, encoding="utf-8")
    os.chmod(out / "pdbedit-L.txt", 0o600)
    top = []
    if SHARE_ROOT.exists():
        for p in sorted(SHARE_ROOT.iterdir(), key=lambda x: x.name):
            try:
                st = p.lstat()
                top.append(f"{stat.S_IMODE(st.st_mode):04o} {st.st_uid}:{st.st_gid} {p}\n")
            except OSError as e:
                top.append(f"ERROR {p}: {e}\n")
    (out / "share-root-top.txt").write_text("".join(top), encoding="utf-8")
    os.chmod(out / "share-root-top.txt", 0o600)
    audit("snapshot", detail=f"{reason} -> {out}")
    return out


def user_groups(username):
    p = run(["/usr/bin/id", "-nG", username])
    return p.stdout.strip().split() if p.returncode == 0 else []


def user_group_details(username):
    user = get_user(username)
    if not user:
        return "", []
    try:
        primary = grp.getgrgid(user.pw_gid).gr_name
    except KeyError:
        primary = f"GID-{user.pw_gid}"
    all_groups = user_groups(username)
    supplementary = [name for name in all_groups if name != primary]
    return primary, supplementary


def print_users():
    accounts = samba_accounts()
    departed = departed_users()
    pm = portal_map().get("users", {})
    pm = pm if isinstance(pm, dict) else {}
    names = sorted(business_user_names(accounts, pm))
    rows = []
    counters = {
        "正常": 0,
        "已停用": 0,
        "已锁定": 0,
        "未创建Samba账号": 0,
        "已删除Samba登录": 0,
        "已离职": 0,
        "异常：缺少Linux账号": 0,
    }
    for index, name in enumerate(names, 1):
        info = pm.get(name, {}) if isinstance(pm.get(name, {}), dict) else {}
        account = accounts.get(name, {})
        status_text = account_status(name, accounts, departed, pm)
        counters[status_text] = counters.get(status_text, 0) + 1
        full_name = info.get("full_name") or account.get("full_name") or "—"
        email = info.get("email") or "—"
        primary, supplementary = user_group_details(name)
        rows.append([index, name, status_text, primary or "—", "、".join(supplementary) or "—", full_name, email])
    print_table(
        ["序号", "用户名", "状态", "主组", "附加组", "姓名/备注", "邮箱"],
        rows,
        [4, 20, 22, 20, 30, 18, 34],
        right_columns={0},
    )
    print(
        "统计：共 {total} 个业务账户｜正常 {normal}｜停用/锁定 {disabled}｜已离职 {departed}｜"
        "已删除 Samba 登录 {removed}｜未创建 Samba 账号 {missing}｜异常 {broken}".format(
            total=len(rows),
            normal=counters.get("正常", 0),
            disabled=counters.get("已停用", 0) + counters.get("已锁定", 0),
            departed=counters.get("已离职", 0),
            removed=counters.get("已删除Samba登录", 0),
            missing=counters.get("未创建Samba账号", 0),
            broken=counters.get("异常：缺少Linux账号", 0),
        )
    )
    print("状态说明：“未创建 Samba 账号”表示该用户名从未创建或尚未创建 Samba 口令条目。")
    print("          “已删除 Samba 登录”表示管理员明确删除了 Samba 口令；Linux 身份、组和数据仍完整保留。")
    print("          “已离职”表示已通过本管理器完成离职处理：Samba 口令已删除，Linux 账户及全部文件仍保留。")
    print("          删除 Linux 账号会去掉该用户及其同名空闲私人组；共享文件保留，属主变成数字 UID。")


def create_user():
    username = input("新用户名：").strip()
    if not valid_user(username):
        print("用户名不合法或属于保护账户。")
        return
    if get_user(username) or username in samba_users() or reserved_user_uid(username):
        print("Linux 或 Samba 用户已存在，或用户名属于已删除账号的历史记录。")
        return
    full_name = input("姓名/备注：").strip()
    primary_group = input("主组（必填，必须是已有用户组）：").strip()
    if not valid_group(primary_group) or not get_group(primary_group):
        print("主组不存在或属于保护组。")
        return
    raw_supplementary = input("附加组（可留空，多个用逗号或空格分隔）：").strip()
    supplementary_groups = list(dict.fromkeys(
        name for name in re.split(r"[\s,]+", raw_supplementary) if name and name != primary_group
    ))
    if len(supplementary_groups) > 32 or any(not valid_group(name) or not get_group(name) for name in supplementary_groups):
        print("附加组不存在、属于保护组或数量过多。")
        return
    email = input("绑定邮箱（可留空）：").strip()
    if email and ("@" not in email or len(email) > 254):
        print("邮箱格式不合法。")
        return
    password = getpass.getpass("初始 Samba 密码（至少 8 位）：")
    password2 = getpass.getpass("再次输入密码：")
    if password != password2 or len(password) < 8:
        print("密码不一致或长度不足。")
        return
    print(f"计划：创建 Linux 账户 {username}（禁止 shell、无 home），创建 Samba 账户，主组={primary_group}，附加组={','.join(supplementary_groups) or '-'}，邮箱={email or '-'}")
    if not confirm_exact("该操作不会创建或修改共享目录。", f"CREATE {username}"):
        print("已取消。")
        return
    backup = snapshot(f"user-create-{username}")
    created_linux = False
    try:
        args = ["/usr/sbin/useradd", "-M", "-s", "/sbin/nologin", "-u", str(available_business_uid()), "-g", primary_group]
        if full_name:
            args += ["-c", full_name]
        if supplementary_groups:
            args += ["-G", ",".join(supplementary_groups)]
        args.append(username)
        run(args, check=True)
        created_linux = True
        run(["/usr/bin/passwd", "-l", username], check=False)
        p = run(["/usr/bin/smbpasswd", "-s", "-a", username],
                input_text=f"{password}\n{password}\n")
        if p.returncode:
            raise RuntimeError(p.stdout.strip())
        data = portal_map()
        data.setdefault("users", {})[username] = {"full_name": full_name or username, "email": email}
        save_portal_map(data)
        audit("user-create", detail=f"user={username} primary_group={primary_group} supplementary_groups={','.join(supplementary_groups) or '-'} backup={backup}")
        print("用户创建成功。")
    except Exception as e:
        if created_linux:
            run(["/usr/sbin/userdel", username])
        audit("user-create", "FAIL", f"user={username} error={e} backup={backup}")
        print(f"创建失败，已回滚新 Linux 账户：{e}")


def reset_password():
    username = input("用户名：").strip()
    if not valid_user(username) or username not in samba_users():
        print("Samba 用户不存在或属于保护账户。")
        return
    password = getpass.getpass("新 Samba 密码（至少 8 位）：")
    password2 = getpass.getpass("再次输入：")
    if password != password2 or len(password) < 8:
        print("密码不一致或长度不足。")
        return
    if not confirm_exact("将只重置此 Samba 账户密码。", f"RESET {username}"):
        print("已取消。")
        return
    backup = snapshot(f"password-reset-{username}")
    p = run(["/usr/bin/smbpasswd", "-s", username], input_text=f"{password}\n{password}\n")
    if p.returncode:
        audit("password-reset", "FAIL", f"user={username} {p.stdout.strip()}")
        print("修改失败：" + p.stdout.strip())
    else:
        audit("password-reset", detail=f"user={username} backup={backup}")
        print("Samba 密码已更新。")


def set_email():
    username = input("Samba 用户名：").strip()
    if username not in samba_users():
        print("Samba 用户不存在。")
        return
    email = input("新邮箱（留空表示清除）：").strip()
    if email and ("@" not in email or len(email) > 254):
        print("邮箱格式不合法。")
        return
    full_name = input("姓名/显示名（留空保留）：").strip()
    data = portal_map()
    old = data.setdefault("users", {}).get(username, {})
    if not isinstance(old, dict):
        old = {}
    data["users"][username] = {
        "full_name": full_name or old.get("full_name") or samba_users().get(username) or username,
        "email": email,
    }
    snapshot(f"email-update-{username}")
    save_portal_map(data)
    audit("email-update", detail=f"user={username} email={'set' if email else 'cleared'}")
    print("邮箱映射已更新，无需重启门户。")


def disable_enable_user(enable=False):
    username = input("用户名：").strip()
    if not valid_user(username) or username not in samba_users():
        print("用户不存在或属于保护账户。")
        return
    verb = "ENABLE" if enable else "DISABLE"
    if not confirm_exact(f"将{'启用' if enable else '停用'} Samba 登录；不删除文件。", f"{verb} {username}"):
        print("已取消。")
        return
    backup = snapshot(f"user-{verb.lower()}-{username}")
    flag = "-e" if enable else "-d"
    p = run(["/usr/bin/smbpasswd", flag, username])
    if p.returncode:
        audit(f"user-{verb.lower()}", "FAIL", p.stdout.strip())
        print(p.stdout.strip())
        return
    if not enable:
        run(["/usr/sbin/usermod", "-L", username])
    audit(f"user-{verb.lower()}", detail=f"user={username} backup={backup}")
    print("操作成功。")


def delete_account_interactive(retire=False):
    username = input("要删除的用户名：").strip()
    if not valid_user(username) or username not in samba_users():
        print("Samba 用户不存在或属于保护账户。")
        return
    if username in referenced_users():
        print("该用户被共享配置直接引用，请先取消访问。")
        return
    verb = "RETIRE" if retire else "DELETE-SAMBA"
    if not confirm_exact("将删除 Samba 和 Linux 账号及组关系，保留文件、原 UID 和历史记录。", verb + " " + username):
        print("已取消。")
        return
    account = samba_accounts().get(username, {})
    backup = snapshot("account-delete-" + username)
    result = run(["/usr/bin/smbpasswd", "-x", username])
    if result.returncode:
        audit("user-retire" if retire else "samba-user-delete", "FAIL", result.stdout.strip())
        print("Samba 删除失败：" + result.stdout.strip())
        return
    mark_samba_removed(username, account)
    try:
        if get_user(username):
            _, uid, _ = delete_linux_user(username)
        else:
            uid = "missing"
    except Exception as exc:
        audit("user-retire" if retire else "samba-user-delete", "FAIL", "user=%s error=%s backup=%s" % (username, exc, backup))
        print("Samba 登录已删除，但 Linux 账号清理未完成：%s" % exc)
        return
    audit("user-retire" if retire else "samba-user-delete", detail="user=%s uid=%s backup=%s" % (username, uid, backup))
    print("账号已删除；文件和历史记录保留。")


def delete_samba_user_only():
    delete_account_interactive(False)


def retire_user():
    delete_account_interactive(True)


def delete_linux_user(username):
    if not valid_user(username):
        raise ValueError("用户不存在或属于保护账户")
    user = get_user(username)
    if not user:
        raise ValueError("Linux 用户不存在")
    if username in samba_users():
        raise ValueError("请先办理离职或删除 Samba 登录")
    if username in referenced_users():
        raise ValueError("该用户仍出现在共享的允许名单里，请先在「目录与共享」取消访问")
    uid = user.pw_uid
    try:
        old_group_name = grp.getgrgid(user.pw_gid).gr_name
    except KeyError:
        old_group_name = ""
    backup = snapshot("linux-user-delete-" + username)
    remember_linux_identity(username, uid)
    p = run(["/usr/sbin/userdel", username])
    if p.returncode:
        raise RuntimeError((p.stdout or "").strip() or "userdel 失败；Samba 登录已删除，Linux 账号仍保留，请检查后重试")
    if get_user(username):
        raise RuntimeError("删除命令已执行，但 Linux 用户仍存在")
    remember_linux_identity(username, uid, deleted=True)
    # Keep the old group: retained files may still reference its GID.
    group_deleted = ""
    return backup, uid, group_deleted


def delete_linux_user_account():
    username = input("要删除的 Linux 用户名：").strip()
    if not valid_user(username) or not get_user(username):
        print("Linux 用户不存在或属于保护账户。")
        return
    if username in samba_users():
        print("请先办理离职或删除 Samba 登录。")
        return
    print("将删除 Linux 账号，保留所有文件及原数字 UID；管理系统保留账号历史。")
    print("若该用户还在共享允许名单里，请先取消访问。同名且空闲的私人组会一并删除。")
    if not confirm_exact("此操作不可恢复 Linux 账号。", "DELETE-LINUX " + username):
        print("已取消。")
        return
    try:
        backup, uid, group_deleted = delete_linux_user(username)
    except (ValueError, RuntimeError) as exc:
        audit("linux-user-delete", "FAIL", "user=%s %s" % (username, exc))
        print(str(exc))
        return
    extra = " group=%s" % group_deleted if group_deleted else ""
    audit("linux-user-delete", detail="user=%s uid=%s backup=%s%s" % (username, uid, backup, extra))
    print("Linux 账号已删除。")



def print_groups():
    referenced = referenced_groups()
    accounts = samba_accounts()
    names = business_user_names(accounts, portal_map().get("users", {}))
    relevant = set(referenced)
    for username in names:
        relevant.update(user_groups(username))
    rows = []
    for g in sorted(grp.getgrall(), key=lambda x: (x.gr_gid, x.gr_name)):
        if g.gr_name not in relevant:
            continue
        members = set(g.gr_mem)
        members.update(u.pw_name for u in pwd.getpwall() if u.pw_gid == g.gr_gid and u.pw_name in names)
        state = "共享引用" if g.gr_name in referenced else "用户所属"
        rows.append([len(rows) + 1, g.gr_name, g.gr_gid, state, len(members), "、".join(sorted(members)) or "—"])
    print_table(
        ["序号", "用户组", "GID", "状态", "成员数", "成员"],
        rows,
        [4, 22, 8, 12, 8, 52],
        right_columns={0, 2, 4},
    )
    print(f"统计：共 {len(rows)} 个业务相关用户组，其中 {sum(1 for row in rows if row[3] == '共享引用')} 个被 Samba 共享引用。")


def create_group():
    name = input("新用户组名：").strip()
    if not valid_group(name):
        print("组名不合法或属于保护组。")
        return
    if get_group(name):
        print("用户组已存在。")
        return
    if not confirm_exact("将创建新的 Linux 用户组。", f"CREATE-GROUP {name}"):
        print("已取消。")
        return
    backup = snapshot(f"group-create-{name}")
    p = run(["/usr/sbin/groupadd", name])
    if p.returncode:
        audit("group-create", "FAIL", p.stdout.strip())
        print(p.stdout.strip())
    else:
        audit("group-create", detail=f"group={name} backup={backup}")
        print("用户组已创建。")


def group_membership(add=True):
    group = input("用户组：").strip()
    raw = input("用户名（多个用逗号分隔）：").strip()
    names = []
    seen = set()
    for part in raw.replace("，", ",").split(","):
        name = part.strip()
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        names.append(name)
    if not get_group(group):
        print("用户组不存在。")
        return
    if not names:
        print("请至少填写一个用户名。")
        return
    if len(names) > 64:
        print("一次最多 64 个用户。")
        return
    missing = [name for name in names if not get_user(name)]
    if missing:
        print("用户不存在：" + "、".join(missing))
        return
    action = "ADD" if add else "REMOVE"
    if not add:
        gid = get_group(group).gr_gid
        primary = [name for name in names if get_user(name).pw_gid == gid]
        if primary:
            print("不能从用户的主组中移除：" + "、".join(primary) + "。请先修改主组。")
            return
    if len(names) == 1:
        phrase = "%s %s %s" % (action, names[0], group)
    else:
        phrase = "%s-MEMBERS %s" % (action, group)
    if not confirm_exact("将%s用户组 %s：%s" % ("添加到" if add else "移出", group, "、".join(names)), phrase):
        print("已取消。")
        return
    backup = snapshot("group-%s-%s" % (action.lower(), group))
    done = []
    for username in names:
        if add:
            p = run(["/usr/sbin/usermod", "-aG", group, username])
        else:
            p = run(["/usr/bin/gpasswd", "-d", username, group])
        if p.returncode:
            audit("group-%s" % action.lower(), "FAIL", p.stdout.strip())
            if done:
                print("已完成：" + "、".join(done))
            print("失败于 %s：%s" % (username, p.stdout.strip()))
            return
        done.append(username)
    audit("group-%s" % action.lower(), detail="users=%s group=%s backup=%s" % (",".join(done), group, backup))
    print("组成员关系已更新。")


def apply_primary_group(username, new_primary, delete_old=False):
    user = get_user(username)
    new_group = get_group(new_primary)
    if not valid_user(username) or not user:
        raise ValueError("Linux 用户不存在或属于保护账户")
    if not valid_group(new_primary) or not new_group:
        raise ValueError("新主组不存在或属于保护组")
    try:
        old_group = grp.getgrgid(user.pw_gid)
    except KeyError:
        raise ValueError("当前主组 GID 无法解析，请先修复账户数据库")
    if old_group.gr_name == new_primary:
        raise ValueError("新主组与当前主组相同")
    if delete_old:
        if old_group.gr_name != username:
            raise ValueError("只能自动删除与用户名同名的旧私人组")
        if old_group.gr_name in referenced_groups():
            raise ValueError("旧私人组仍被 Samba 配置引用，拒绝删除")
        if old_group.gr_mem:
            raise ValueError("旧私人组仍有附加成员，拒绝删除")
        other_primary = [u.pw_name for u in pwd.getpwall() if u.pw_gid == old_group.gr_gid and u.pw_name != username]
        if other_primary:
            raise ValueError("旧私人组仍是其他用户的主组，拒绝删除")
        try:
            scan = run(["/usr/bin/find", str(SHARE_ROOT), "-xdev", "-gid",
                         str(old_group.gr_gid), "-print", "-quit"], timeout=30)
        except subprocess.TimeoutExpired:
            raise RuntimeError("检查共享数据的旧 GID 超时，未执行变更")
        if scan.returncode:
            raise RuntimeError("检查共享数据的旧 GID 失败，未执行变更")
        if scan.stdout.strip():
            raise ValueError("共享数据仍有文件使用旧组：%s；请先处理归属" % scan.stdout.strip())
    p = run(["/usr/sbin/usermod", "-g", new_primary, username])
    if p.returncode:
        raise RuntimeError(p.stdout.strip())
    refreshed = get_group(new_primary)
    if refreshed and username in refreshed.gr_mem:
        run(["/usr/bin/gpasswd", "-d", username, new_primary])
    if delete_old:
        p = run(["/usr/sbin/groupdel", old_group.gr_name])
        if p.returncode:
            run(["/usr/sbin/usermod", "-g", old_group.gr_name, username])
            raise RuntimeError("删除旧私人组失败，主组变更已回滚：" + p.stdout.strip())
    return old_group.gr_name


def supplementary_group_names(username):
    return [g.gr_name for g in grp.getgrall() if username in g.gr_mem]


def apply_supplementary_groups(username, groups):
    user = get_user(username)
    if not valid_user(username) or not user:
        raise ValueError("Linux 用户不存在或属于保护账户")
    wanted = []
    seen = set()
    for name in groups:
        name = str(name).strip()
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        wanted.append(name)
    if len(wanted) > 64:
        raise ValueError("一次最多 64 个")
    try:
        primary = grp.getgrgid(user.pw_gid).gr_name
    except KeyError:
        raise ValueError("当前主组 GID 无法解析，请先修复账户数据库")
    if any(name == primary for name in wanted):
        raise ValueError("主组不要放进附加组名单")
    missing = [name for name in wanted if not get_group(name)]
    if missing:
        raise ValueError("用户组不存在：" + "、".join(missing))
    protected = [name for name in wanted if not valid_group(name)]
    if protected:
        raise ValueError("用户组不存在或属于保护组：" + "、".join(protected))
    current = supplementary_group_names(username)
    to_add = [name for name in wanted if name not in current]
    to_del = [name for name in current if name not in wanted and valid_group(name)]
    done = []
    for name in to_add:
        proc = run(["/usr/sbin/usermod", "-aG", name, username])
        if proc.returncode:
            raise RuntimeError("%s：%s" % (name, proc.stdout.strip()))
        done.append("+" + name)
    for name in to_del:
        proc = run(["/usr/bin/gpasswd", "-d", username, name])
        if proc.returncode:
            raise RuntimeError("%s：%s" % (name, proc.stdout.strip()))
        done.append("-" + name)
    return done


def _parse_names(raw):
    names = []
    seen = set()
    for part in raw.replace("，", ",").split(","):
        name = part.strip()
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        names.append(name)
    return names


def group_primary_membership(add=True):
    group = input("用户组：").strip()
    raw = input("用户名（多个用逗号分隔）：").strip()
    names = _parse_names(raw)
    dest = group
    if not add:
        dest = input("迁入的新主组：").strip()
    if not get_group(group):
        print("用户组不存在。")
        return
    if not names:
        print("请至少填写一个用户名。")
        return
    if len(names) > 64:
        print("一次最多 64 个用户。")
        return
    missing = [name for name in names if not get_user(name)]
    if missing:
        print("用户不存在：" + "、".join(missing))
        return
    if add:
        dest = group
        gid = get_group(group).gr_gid
        already = [name for name in names if get_user(name).pw_gid == gid]
        if already:
            print("已经是该组的主组成员：" + "、".join(already))
            return
        phrase = "ADD-PRIMARY " + group
        title = "设为主组"
    else:
        if not dest or dest == group:
            print("请填写与当前组不同的新主组。")
            return
        if not valid_group(dest) or not get_group(dest):
            print("新主组不存在或属于保护组。")
            return
        gid = get_group(group).gr_gid
        not_here = [name for name in names if get_user(name).pw_gid != gid]
        if not_here:
            print("不是该组的主组成员：" + "、".join(not_here))
            return
        phrase = "MOVE-PRIMARY " + group
        title = "迁出主组"
    if not confirm_exact("%s %s → %s：%s。不会删用户或文件。" % (title, group, dest, "、".join(names)), phrase):
        print("已取消。")
        return
    backup = snapshot("group-primary-%s-%s" % ("add" if add else "move", group))
    done = []
    for username in names:
        try:
            apply_primary_group(username, dest, False)
        except Exception as exc:
            audit("primary-group-change", "FAIL", str(exc))
            print("已完成 %s；失败于 %s：%s" % ("、".join(done) or "无", username, exc))
            return
        done.append(username)
    audit("primary-group-change", detail="users=%s group=%s new_primary=%s backup=%s" % (",".join(done), group, dest, backup))
    print("主组已更新。")


def change_supplementary_groups_interactive():
    username = input("用户名：").strip()
    user = get_user(username)
    if not valid_user(username) or not user:
        print("Linux 用户不存在或属于保护账户。")
        return
    current = supplementary_group_names(username)
    print("当前附加组：" + ("、".join(current) if current else "无"))
    raw = input("新的附加组（逗号分隔，留空表示清空）：").strip()
    wanted = _parse_names(raw)
    if not confirm_exact("设置 %s 的附加组为：%s" % (username, "、".join(wanted) or "（清空）"), "SET-GROUPS " + username):
        print("已取消。")
        return
    backup = snapshot("user-groups-" + username)
    try:
        done = apply_supplementary_groups(username, wanted)
    except Exception as exc:
        audit("user-groups", "FAIL", str(exc))
        print(str(exc))
        return
    audit("user-groups", detail="user=%s changes=%s backup=%s" % (username, ",".join(done) or "none", backup))
    print("附加组已更新。")


def change_primary_group():
    username = input("用户名：").strip()
    new_primary = input("新主组：").strip()
    user = get_user(username)
    new_group = get_group(new_primary)
    if not valid_user(username) or not user:
        print("Linux 用户不存在或属于保护账户。")
        return
    if not valid_group(new_primary) or not new_group:
        print("新主组不存在或属于保护组。")
        return
    try:
        old_group = grp.getgrgid(user.pw_gid)
    except KeyError:
        print("当前主组 GID 无法解析，请先修复账户数据库。")
        return
    if old_group.gr_name == new_primary:
        print("新主组与当前主组相同。")
        return
    delete_old = False
    if old_group.gr_name == username:
        print(f"旧主组 {old_group.gr_name} 是用户名同名私人组。")
        delete_old = confirm_exact(
            "如选择删除，将先检查 Samba 引用、其他成员和共享数据旧 GID；不会删除用户或文件。",
            f"DELETE-PRIVATE-GROUP {old_group.gr_name}",
        )
    if delete_old:
        if old_group.gr_name in referenced_groups():
            print("拒绝操作：旧私人组仍被 Samba 配置引用。")
            return
        if old_group.gr_mem:
            print("拒绝操作：旧私人组仍有附加成员。")
            return
        other_primary = [u.pw_name for u in pwd.getpwall()
                         if u.pw_gid == old_group.gr_gid and u.pw_name != username]
        if other_primary:
            print("拒绝操作：旧私人组仍是其他用户的主组。")
            return
        try:
            scan = run(["/usr/bin/find", str(SHARE_ROOT), "-xdev", "-gid",
                        str(old_group.gr_gid), "-print", "-quit"], timeout=30)
        except subprocess.TimeoutExpired:
            print("共享数据旧 GID 检查超时，未执行任何变更。")
            return
        if scan.returncode:
            print("共享数据旧 GID 检查失败，未执行任何变更。")
            return
        if scan.stdout.strip():
            print(f"拒绝删除旧组：共享数据仍有文件属于旧 GID：{scan.stdout.strip()}")
            return
    print(f"计划：用户={username}，主组 {old_group.gr_name} -> {new_primary}，删除旧私人组={'是' if delete_old else '否'}。")
    if not confirm_exact("不会删除 Linux/Samba 用户及任何数据。", f"PRIMARY-GROUP {username} {new_primary}"):
        print("已取消。")
        return
    backup = snapshot(f"primary-group-{username}-{new_primary}")
    p = run(["/usr/sbin/usermod", "-g", new_primary, username])
    if p.returncode:
        audit("primary-group-change", "FAIL", p.stdout.strip())
        print(p.stdout.strip())
        return
    refreshed = get_group(new_primary)
    if refreshed and username in refreshed.gr_mem:
        run(["/usr/bin/gpasswd", "-d", username, new_primary])
    if delete_old:
        p = run(["/usr/sbin/groupdel", old_group.gr_name])
        if p.returncode:
            run(["/usr/sbin/usermod", "-g", old_group.gr_name, username])
            audit("primary-group-change", "FAIL",
                  f"user={username} rollback=true error={p.stdout.strip()} backup={backup}")
            print("删除旧私人组失败，主组变更已回滚：" + p.stdout.strip())
            return
    audit("primary-group-change",
          detail=f"user={username} old_primary={old_group.gr_name} new_primary={new_primary} old_private_deleted={str(delete_old).lower()} data=untouched backup={backup}")
    print("主组已更新。" + ("旧同名私人组已安全删除。" if delete_old else "旧组已保留。"))


def all_smb_text():
    text = SMB_CONF.read_text(encoding="utf-8", errors="replace")
    if MANAGED_CONF.exists():
        text += "\n" + MANAGED_CONF.read_text(encoding="utf-8", errors="replace")
    return text


def referenced_groups():
    return set(re.findall(r"(?<![A-Za-z0-9_.-])[@+]([A-Za-z_][A-Za-z0-9_.-]*)", all_smb_text()))


def delete_group():
    name = input("要删除的用户组：").strip()
    if not valid_group(name) or not get_group(name):
        print("用户组不存在或属于保护组。")
        return
    g = get_group(name)
    primary = [u.pw_name for u in pwd.getpwall() if u.pw_gid == g.gr_gid]
    if g.gr_mem or primary:
        print("拒绝删除：该组仍有成员或被用作主组。")
        return
    if name in referenced_groups():
        print("拒绝删除：该组仍被 Samba 配置引用。")
        return
    if not confirm_exact("该操作只删除空的 Linux 用户组。", f"DELETE-GROUP {name}"):
        print("已取消。")
        return
    backup = snapshot(f"group-delete-{name}")
    p = run(["/usr/sbin/groupdel", name])
    if p.returncode:
        audit("group-delete", "FAIL", p.stdout.strip())
        print(p.stdout.strip())
    else:
        audit("group-delete", detail=f"group={name} backup={backup}")
        print("空用户组已删除。")


def parse_testparm_shares():
    p = run(["/usr/bin/testparm", "-s", "--suppress-prompt"])
    shares = []
    current = None
    for raw in p.stdout.splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            if current.lower() not in RESERVED_SHARES:
                shares.append({
                    "name": current,
                    "path": "",
                    "valid_users": "",
                    "read_list": "",
                    "write_list": "",
                    "guest_ok": "no",
                    "read_only": "yes",
                })
        elif current and shares and shares[-1]["name"] == current and "=" in line:
            k, v = [x.strip() for x in line.split("=", 1)]
            k = k.lower()
            if k == "path":
                shares[-1]["path"] = v
            elif k == "valid users":
                shares[-1]["valid_users"] = v
            elif k == "guest ok":
                shares[-1]["guest_ok"] = v.lower()
            elif k == "read only":
                shares[-1]["read_only"] = v.lower()
            elif k == "read list":
                shares[-1]["read_list"] = v
            elif k == "write list":
                shares[-1]["write_list"] = v
    return shares


def share_right(token, read_names, write_names, writable_share):
    key = (token or "").lower()
    if key in write_names:
        return "可写"
    if key in read_names:
        return "只读"
    return "可写" if writable_share else "只读"


def share_subjects(share):
    """Who may connect, and whether that subject may write.

    A write-list entry wins over a read-list entry. With neither list, the
    share read only flag applies to every subject.
    """
    writable_share = str(share.get("read_only", "yes")).lower() not in ("yes", "true", "1")
    read_names = {item.lower() for item in split_access_list(share.get("read_list"))}
    write_names = {item.lower() for item in split_access_list(share.get("write_list"))}
    if share.get("valid_users"):
        names = split_access_list(share.get("valid_users"))
    elif str(share.get("guest_ok", "")).lower() in ("yes", "true", "1"):
        names = ["公开/访客"]
    else:
        names = ["未显式限制"]
    rows = []
    for name in names:
        right = share_right(name, read_names, write_names, writable_share)
        rows.append({"name": name, "right": right, "write": right == "可写"})
    return rows


def acl_named_subjects(text):
    """Named user:/group: ACL entries that grant some permission. Owner entries are omitted."""
    users, groups = [], []
    seen_users, seen_groups = set(), set()
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("mask"):
            continue
        if line.startswith("default:"):
            line = line[len("default:"):]
        parts = line.split(":")
        if len(parts) < 3:
            continue
        kind, name, perm = parts[0], parts[1], parts[2].split("#", 1)[0]
        if kind not in ("user", "group") or not name:
            continue
        if "r" not in perm and "w" not in perm and "x" not in perm:
            continue
        key = name.lower()
        if kind == "user" and key not in seen_users:
            seen_users.add(key)
            users.append(name)
        elif kind == "group" and key not in seen_groups:
            seen_groups.add(key)
            groups.append(name)
    return users, groups


def acl_rows(text):
    """Readable directory ACL rows. A full-access mask is omitted."""
    owner = ""
    group = ""
    entries = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if line.startswith("# owner:"):
            owner = line.split(":", 1)[1].strip()
            continue
        if line.startswith("# group:"):
            group = line.split(":", 1)[1].strip()
            continue
        if not line or line.startswith("#"):
            continue
        scope = "目录"
        if line.startswith("default:"):
            scope = "新建文件"
            line = line[len("default:"):]
        parts = line.split(":")
        if len(parts) < 3:
            continue
        kind, name, perm = parts[0], parts[1], parts[2].split("#", 1)[0]
        if kind == "mask" and "r" in perm and "w" in perm and "x" in perm:
            continue
        if kind == "user" and not name:
            who, label = "所有者", owner or "所有者"
        elif kind == "group" and not name:
            who, label = "所属组", group or "所属组"
        elif kind == "other":
            who, label = "其他人", "其他人"
        elif kind == "mask":
            who, label = "有效上限", "mask"
        elif kind == "user":
            who, label = "用户", name
        elif kind == "group":
            who, label = "用户组", name
        else:
            continue
        entries.append({
            "scope": scope,
            "who": who,
            "name": label,
            "read": "r" in perm,
            "write": "w" in perm,
            "exec": "x" in perm,
        })
    return {"owner": owner, "group": group, "entries": entries}


def print_shares():
    shares = parse_testparm_shares()
    rows = []
    missing = 0
    for index, share in enumerate(shares, 1):
        path = share["path"]
        path_ok = bool(path) and Path(path).is_dir()
        status_text = "正常" if path_ok else "路径缺失"
        if not path_ok:
            missing += 1
        mode = "只读" if share.get("read_only") in ("yes", "true", "1") else "读写"
        access = "、".join("%s %s" % (item["name"], item["right"]) for item in share_subjects(share))
        rows.append([index, share["name"], status_text, mode, path or "—", access])
    print_table(
        ["序号", "共享名", "状态", "模式", "目录路径", "访问主体"],
        rows,
        [4, 22, 10, 8, 48, 46],
        right_columns={0},
    )
    print(f"统计：共 {len(rows)} 个共享｜正常 {len(rows) - missing}｜路径异常 {missing}")


def safe_share_path(raw):
    ok_root, root_msg = validate_non_root_dir(str(SHARE_ROOT), "共享根目录 (share_root)")
    if not ok_root:
        raise ValueError(root_msg)
    p = Path(raw)
    if not p.is_absolute():
        p = SHARE_ROOT / p
    resolved_parent = p.parent.resolve()
    candidate = resolved_parent / p.name
    try:
        common = os.path.commonpath([str(SHARE_ROOT), str(candidate)])
    except ValueError:
        raise ValueError("路径无效")
    if common != str(SHARE_ROOT) or candidate == SHARE_ROOT:
        raise ValueError(f"路径必须位于 {SHARE_ROOT} 下且不能是根目录")
    if candidate.exists() or candidate.is_symlink():
        actual = candidate.resolve()
        if os.path.commonpath([str(SHARE_ROOT), str(actual)]) != str(SHARE_ROOT) or actual == SHARE_ROOT:
            raise ValueError("路径解析后越出共享根目录")
        return actual
    return candidate


def ensure_managed_include():
    if not MANAGED_CONF.exists():
        MANAGED_CONF.write_text(f"# Managed by {Path(__file__).resolve()}\n", encoding="utf-8")
        os.chmod(MANAGED_CONF, 0o600)
    text = SMB_CONF.read_text(encoding="utf-8", errors="replace")
    include_line = f"include = {MANAGED_CONF}"
    if re.search(r"(?im)^\s*include\s*=\s*" + re.escape(str(MANAGED_CONF)) + r"\s*$", text):
        return
    lines = text.splitlines(True)
    insert_at = len(lines)
    seen_global = False
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.lower() == "[global]":
            seen_global = True
            continue
        if seen_global and stripped.startswith("[") and stripped.endswith("]"):
            insert_at = i
            break
    if not seen_global:
        raise RuntimeError("smb.conf 缺少 [global]")
    lines.insert(insert_at, f"\n\t{include_line}\n")
    fd, tmp = tempfile.mkstemp(prefix=".smb.conf.", dir=str(SMB_CONF.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.writelines(lines)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        p = run(["/usr/bin/testparm", "-s", tmp])
        if p.returncode:
            raise RuntimeError("加入 include 后配置校验失败：" + p.stdout.strip())
        os.replace(tmp, SMB_CONF)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def managed_parser():
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.optionxform = str
    if MANAGED_CONF.exists():
        cp.read(MANAGED_CONF, encoding="utf-8")
    return cp


def save_managed(cp):
    old = MANAGED_CONF.read_bytes() if MANAGED_CONF.exists() else None
    fd, tmp = tempfile.mkstemp(prefix=".smb-managed.", dir=str(MANAGED_CONF.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(f"# Managed by {Path(__file__).resolve()}\n")
            cp.write(f, space_around_delimiters=True)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, MANAGED_CONF)
        p = run(["/usr/bin/testparm", "-s", "--suppress-prompt"])
        if p.returncode:
            raise RuntimeError(p.stdout.strip())
        service = "smb" if run(["/usr/bin/systemctl", "is-active", "smb"]).returncode == 0 else "smbd"
        p = run(["/usr/bin/systemctl", "reload", service])
        if p.returncode:
            raise RuntimeError("Samba reload 失败：" + p.stdout.strip())
    except Exception:
        if old is None:
            if MANAGED_CONF.exists():
                MANAGED_CONF.unlink()
        else:
            MANAGED_CONF.write_bytes(old)
            os.chmod(MANAGED_CONF, 0o600)
        raise
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def create_directory_share():
    raw = input(f"目录名或 {SHARE_ROOT} 下的绝对路径：").strip()
    try:
        path = safe_share_path(raw)
    except Exception as e:
        print(e)
        return
    group = input("负责用户组：").strip()
    if not valid_group(group) or not get_group(group):
        print("用户组不存在或属于保护组。")
        return
    share = input("Samba 共享名（留空表示只建目录）：").strip()
    if share and (not SHARE_RE.fullmatch(share) or share.lower() in RESERVED_SHARES):
        print("共享名不合法。")
        return
    if path.exists():
        print("目录已经存在，拒绝覆盖。")
        return
    if share and any(x["name"].lower() == share.lower() for x in parse_testparm_shares()):
        print("共享名已存在。")
        return
    print(f"计划：mkdir {path}，属主 root:{group}，模式 2770，默认 ACL 赋予 @{group} rwx")
    if share:
        print(f"并在独立文件 {MANAGED_CONF} 中创建共享 [{share}]。")
    if not confirm_exact("不会修改其他目录。", f"CREATE-DIR {path.name}"):
        print("已取消。")
        return
    backup = snapshot(f"directory-create-{path.name}")
    created = False
    try:
        path.mkdir(mode=0o2770)
        created = True
        os.chown(path, 0, get_group(group).gr_gid)
        os.chmod(path, 0o2770)
        run(["/usr/bin/setfacl", "-m", f"g:{group}:rwx,m:rwx", str(path)], check=True)
        run(["/usr/bin/setfacl", "-d", "-m", f"g:{group}:rwx,m:rwx", str(path)], check=True)
        if share:
            ensure_managed_include()
            cp = managed_parser()
            cp.add_section(share)
            cp.set(share, "path", str(path))
            cp.set(share, "browseable", "yes")
            cp.set(share, "read only", "no")
            cp.set(share, "valid users", f"@{group}")
            cp.set(share, "write list", f"@{group}")
            cp.set(share, "force group", group)
            cp.set(share, "create mask", "0660")
            cp.set(share, "force create mode", "0660")
            cp.set(share, "directory mask", "2770")
            cp.set(share, "force directory mode", "2770")
            cp.set(share, "inherit permissions", "yes")
            save_managed(cp)
        audit("directory-create", detail=f"path={path} group={group} share={share} backup={backup}")
        print("目录/共享创建成功。")
    except Exception as e:
        if created:
            try:
                path.rmdir()
            except OSError:
                pass
        audit("directory-create", "FAIL", f"path={path} error={e} backup={backup}")
        print("创建失败，空的新目录已尽量回滚：" + str(e))


def remove_managed_share():
    name = input("要移除的共享名（仅限本工具创建的共享）：").strip()
    cp = managed_parser()
    if not cp.has_section(name):
        print("该共享不在 smb-managed.conf 中，拒绝修改原有 smb.conf。")
        return
    path = cp.get(name, "path", fallback="")
    print(f"将移除共享 [{name}]，目录 {path or '-'} 和数据不会删除。")
    if not confirm_exact("只移除共享配置。", f"REMOVE-SHARE {name}"):
        print("已取消。")
        return
    backup = snapshot(f"share-remove-{name}")
    cp.remove_section(name)
    try:
        save_managed(cp)
        audit("share-remove", detail=f"share={name} path={path} backup={backup}")
        print("共享配置已移除，目录和数据仍保留。")
    except Exception as e:
        audit("share-remove", "FAIL", f"share={name} error={e}")
        print("失败：" + str(e))



def first_payload(path):
    """First file or symlink under path. Empty directories are not data."""
    root = Path(path)
    if root.is_symlink():
        return root
    root_dev = root.stat().st_dev
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(current)
        if here.stat().st_dev != root_dev:
            return here
        for name in list(dirnames):
            child = here / name
            if child.is_symlink() or child.stat().st_dev != root_dev:
                dirnames.remove(name)
                return child
        if filenames:
            return here / filenames[0]
    return None


def remove_empty_tree(path):
    """Remove path and empty directories under it. A file stops the delete."""
    root = Path(path)
    found = first_payload(root)
    if found is not None:
        raise ValueError("目录里还有文件，已停止删除")
    dirs = []
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        if filenames:
            raise ValueError("目录里还有文件，已停止删除")
        for name in list(dirnames):
            child = Path(current) / name
            if child.is_symlink():
                raise ValueError("目录里还有符号链接，已停止删除")
        dirs.append(Path(current))
    for directory in sorted(dirs, key=lambda item: len(item.parts), reverse=True):
        if any(directory.iterdir()):
            raise ValueError("目录不再是空的，已停止删除：" + directory.name)
        directory.rmdir()


def drop_share_section(text, share_name):
    lines, headers = section_spans(text)
    hits = [item for item in headers if item[1] == share_name]
    if len(hits) != 1:
        raise ValueError("配置里的共享段不存在或不唯一")
    start = hits[0][0]
    following = [item[0] for item in headers if item[0] > start]
    end = following[0] if following else len(lines)
    updated = "".join(lines[:start] + lines[end:])
    if updated and not updated.endswith("\n"):
        updated += "\n"
    return updated


def _restore_conf(path, data, mode):
    if data is None:
        if path.exists():
            path.unlink()
    else:
        path.write_bytes(data)
        os.chmod(path, mode)
    reload_samba()


def delete_empty_share_directory(name):
    """Remove a share and its directory only when the directory has no files."""
    shares = [item for item in parse_testparm_shares() if item["name"] == name]
    if len(shares) != 1:
        raise ValueError("共享不存在")
    raw = (shares[0].get("path") or "").strip()
    if not raw:
        raise ValueError("这个共享没有目录路径")
    path = safe_share_path(raw)
    if path.is_symlink() or not path.is_dir():
        raise ValueError("目录不存在或不是普通目录")
    if path.resolve() != Path(raw).resolve():
        raise ValueError("共享路径无法确认")
    others = []
    for item in parse_testparm_shares():
        other = (item.get("path") or "").strip()
        if not other or item["name"] == name:
            continue
        try:
            if Path(other).resolve() == path:
                others.append(item["name"])
        except OSError:
            continue
    if others:
        raise ValueError("还有其他共享指向这个目录：" + "、".join(others))
    sample = first_payload(path)
    if sample is not None:
        try:
            shown = str(sample.relative_to(path))
        except ValueError:
            shown = sample.name
        raise ValueError("目录里还有文件或数据，不能删除：" + shown)
    where = locate_share(name)
    backup = snapshot("share-delete-empty-" + name)
    conf_path = MANAGED_CONF if where == "managed" else SMB_CONF
    original = conf_path.read_bytes() if conf_path.exists() else None
    mode = stat.S_IMODE(conf_path.stat().st_mode) if conf_path.exists() else 0o644
    changed = False
    try:
        if where == "managed":
            cp = managed_parser()
            if not cp.has_section(name):
                raise ValueError("共享配置已变化")
            cp.remove_section(name)
            save_managed(cp)
            changed = True
        else:
            updated = drop_share_section(original.decode("utf-8"), name)
            install_smb_text(updated, mode)
            changed = True
            reload_samba()
        if first_payload(path) is not None:
            raise ValueError("删除前发现新文件，已停止")
        remove_empty_tree(path)
    except Exception as exc:
        if changed:
            try:
                _restore_conf(conf_path, original, mode)
            except Exception as restore_error:
                raise RuntimeError("删除失败（%s），恢复共享配置也失败：%s" % (exc, restore_error))
        raise
    return "share=%s path=%s backup=%s" % (name, path, backup)


def delete_empty_share_interactive():
    name = input("要删除的共享名：").strip()
    shares = [item for item in parse_testparm_shares() if item["name"] == name]
    if len(shares) != 1:
        print("共享不存在。")
        return
    path = (shares[0].get("path") or "").strip() or "—"
    print("将检查目录 %s。只有没有任何文件时才删除目录，并去掉共享 [%s]。" % (path, name))
    if not confirm_exact("有文件会拒绝，不会删除数据。", "DELETE-EMPTY-DIR " + name):
        print("已取消。")
        return
    try:
        detail = delete_empty_share_directory(name)
    except Exception as exc:
        audit("share-delete-empty", "FAIL", "share=%s error=%s" % (name, exc))
        print("失败：" + str(exc))
        return
    audit("share-delete-empty", detail=detail)
    print("空目录和共享配置已删除。")


ACCESS_KEYS = ("valid users", "read list", "write list")


def split_access_list(value):
    value = (value or "").strip()
    if not value:
        return []
    if "," in value:
        return [part.strip() for part in value.split(",") if part.strip()]
    return value.split()


SYSTEM_SHARE_BLOCK = {"root", "nobody", "daemon", "bin", "sys", "sync", "shutdown", "halt", "ftp", "sshd"}


def access_token(kind, name, require_exists=True, allow_protected=False):
    if kind == "group":
        if allow_protected:
            if not GROUP_RE.fullmatch(name or "") or name in {"root", "wheel", "daemon", "bin", "sys"}:
                raise ValueError("用户组不存在或属于系统组")
            if require_exists and not get_group(name):
                raise ValueError("用户组不存在")
            return "@" + name
        if not valid_group(name) or (require_exists and not get_group(name)):
            raise ValueError("用户组不存在或属于保护组")
        return "@" + name
    if kind == "user":
        if allow_protected:
            if not USERNAME_RE.fullmatch(name or "") or name in SYSTEM_SHARE_BLOCK:
                raise ValueError("用户不存在或属于系统账户")
            if require_exists and not get_user(name):
                raise ValueError("用户不存在")
            return name
        if not valid_user(name) or (require_exists and not get_user(name)):
            raise ValueError("用户不存在或属于保护账户")
        return name
    raise ValueError("主体类型无效")


def mutate_access_lists(lists, token, grant, writable, allow_restrict):
    """Return updated valid users / read list / write list.

    None means that smb.conf key is absent and should stay absent.
    A read list entry forces read-only unless the same subject is also on the write list.
    """
    state = {}
    for key in ACCESS_KEYS:
        value = lists.get(key)
        state[key] = None if value is None else list(value)

    def has(items, subject):
        return any(item.lower() == subject.lower() for item in items)

    if grant:
        if not (state["valid users"] or []) and not allow_restrict:
            raise ValueError("该共享当前没有访问主体。加入第一个主体后，只有名单中的用户能连接。确认短语使用 RESTRICT-SHARE 共享名。")
        changed = False
        if state["valid users"] is None:
            state["valid users"] = [token]
            changed = True
        elif not has(state["valid users"], token):
            state["valid users"].append(token)
            changed = True
        if writable:
            if state["write list"] is None:
                state["write list"] = [token]
                changed = True
            elif not has(state["write list"], token):
                state["write list"].append(token)
                changed = True
        elif state["write list"] is not None and has(state["write list"], token):
            state["write list"] = [item for item in state["write list"] if item.lower() != token.lower()]
            changed = True
        if state["read list"] is not None and ((not writable) or state["write list"] is not None):
            if not has(state["read list"], token):
                state["read list"].append(token)
                changed = True
        if not changed:
            raise ValueError("该主体已在共享访问名单中")
        return state

    found = False
    for key in ACCESS_KEYS:
        items = state[key]
        if not items:
            continue
        kept = [item for item in items if item.lower() != token.lower()]
        if len(kept) != len(items):
            found = True
            state[key] = kept
    if not found:
        raise ValueError("访问名单中没有该主体")
    valid = state["valid users"]
    if valid is not None and len(valid) == 0:
        raise ValueError("拒绝移除最后一个访问主体，否则该共享将不再限制谁可以连接")
    return state


def section_spans(text):
    lines = text.splitlines(True)
    headers = []
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]") and len(stripped) > 2:
            headers.append((index, stripped[1:-1].strip()))
    return lines, headers


def locate_share(share_name):
    managed_names = set(managed_parser().sections())
    _lines, headers = section_spans(SMB_CONF.read_text(encoding="utf-8"))
    main_hits = [name for _index, name in headers if name == share_name]
    in_managed = share_name in managed_names
    if in_managed and main_hits:
        raise ValueError("共享段同时存在于 smb.conf 和 smb-managed.conf")
    if in_managed:
        return "managed"
    if len(main_hits) == 1:
        return "main"
    if not main_hits:
        raise ValueError("共享不在 smb.conf 或 smb-managed.conf 中")
    raise ValueError("smb.conf 中共享段不唯一")


def lists_from_section(text, share_name):
    lines, headers = section_spans(text)
    hits = [item for item in headers if item[1] == share_name]
    if len(hits) != 1:
        raise ValueError("配置里的共享段不存在或不唯一")
    start = hits[0][0]
    following = [item[0] for item in headers if item[0] > start]
    end = following[0] if following else len(lines)
    found = {key: None for key in ACCESS_KEYS}
    for line in lines[start + 1:end]:
        if "=" not in line:
            continue
        body = line[:-1] if line.endswith("\n") else line
        key, value = body.split("=", 1)
        canonical = key.strip().lower()
        if canonical not in ACCESS_KEYS:
            continue
        if found[canonical] is not None:
            raise ValueError("共享段中 %s 重复" % canonical)
        found[canonical] = split_access_list(value)
    return found


def rewrite_share_section(text, share_name, new_lists):
    lines, headers = section_spans(text)
    hits = [item for item in headers if item[1] == share_name]
    if len(hits) != 1:
        raise ValueError("配置里的共享段不存在或不唯一")
    start = hits[0][0]
    following = [item[0] for item in headers if item[0] > start]
    end = following[0] if following else len(lines)
    section = lines[start:end]
    indent = "\t"
    key_at = {}
    for index, line in enumerate(section):
        if index == 0 or "=" not in line:
            continue
        body = line[:-1] if line.endswith("\n") else line
        key, _value = body.split("=", 1)
        canonical = key.strip().lower()
        if line.strip():
            indent = line[:len(line) - len(line.lstrip(" \t"))]
        if canonical not in ACCESS_KEYS:
            continue
        if canonical in key_at:
            raise ValueError("共享段中 %s 重复" % canonical)
        key_at[canonical] = index
    for key, tokens in new_lists.items():
        if tokens is None:
            continue
        rendered = "%s%s = %s\n" % (indent, key, ",".join(tokens))
        if key in key_at:
            section[key_at[key]] = rendered
        else:
            if section and not section[-1].endswith("\n"):
                section[-1] += "\n"
            section.append(rendered)
    updated = "".join(lines[:start] + section + lines[end:])
    if not updated.endswith("\n"):
        updated += "\n"
    return updated


def lists_from_parser(cp, share_name):
    found = {key: None for key in ACCESS_KEYS}
    for option in cp.options(share_name):
        canonical = option.lower()
        if canonical not in found:
            continue
        if found[canonical] is not None:
            raise ValueError("共享段中 %s 重复" % canonical)
        found[canonical] = split_access_list(cp.get(share_name, option))
    return found


def apply_managed_lists(cp, share_name, new_lists):
    for key, tokens in new_lists.items():
        if tokens is None:
            continue
        existing = None
        for option in cp.options(share_name):
            if option.lower() == key:
                existing = option
                break
        value = ",".join(tokens)
        if existing is None:
            cp.set(share_name, key, value)
        else:
            cp.set(share_name, existing, value)


def install_smb_text(text, mode):
    fd, tmp = tempfile.mkstemp(prefix=".smb.conf.", dir=str(SMB_CONF.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        checked = run(["/usr/bin/testparm", "-s", tmp])
        if checked.returncode:
            raise RuntimeError("配置校验失败：" + checked.stdout.strip())
        os.replace(tmp, SMB_CONF)
        os.chmod(SMB_CONF, mode)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def reload_samba():
    checked = run(["/usr/bin/testparm", "-s", "--suppress-prompt"])
    if checked.returncode:
        raise RuntimeError(checked.stdout.strip())
    service = "smb" if run(["/usr/bin/systemctl", "is-active", "smb"]).returncode == 0 else "smbd"
    reloaded = run(["/usr/bin/systemctl", "reload", service])
    if reloaded.returncode:
        raise RuntimeError("Samba reload 失败：" + reloaded.stdout.strip())



def normalize_host_list(items):
    """Accept IPv4, a.b.c. prefix, CIDR, or address/netmask. Empty removes the key."""
    if items is None:
        items = []
    if isinstance(items, str):
        items = [part for part in items.replace("，", ",").replace(",", " ").split() if part]
    if not isinstance(items, list):
        raise ValueError("地址名单格式无效")
    out = []
    seen = set()
    for raw in items:
        if not isinstance(raw, str):
            raise ValueError("地址名单格式无效")
        token = validate_host_token(raw.strip())
        if not token:
            continue
        if token.lower() in seen:
            continue
        seen.add(token.lower())
        out.append(token)
    if len(out) > 64:
        raise ValueError("每一侧最多 64 条")
    return out


def validate_host_token(raw):
    token = str(raw or "").strip()
    if not token or len(token) > 64:
        raise ValueError("地址格式无效")
    if any(ch in token for ch in " \t,\n\r\"'"):
        raise ValueError("地址不能包含空格或逗号：" + token)
    if token.endswith("."):
        parts = token[:-1].split(".")
        if not 1 <= len(parts) <= 3:
            raise ValueError("地址段前缀只能有 1 到 3 段：" + token)
        for part in parts:
            if not part.isdigit() or not 0 <= int(part) <= 255 or str(int(part)) != part:
                raise ValueError("地址段前缀无效：" + token)
        return token
    if "/" in token:
        addr, mask = token.split("/", 1)
        if mask.isdigit():
            try:
                net = ipaddress.IPv4Network(token, strict=False)
            except ValueError:
                raise ValueError("CIDR 无效：" + token)
            return str(net)
        try:
            net = ipaddress.IPv4Network(token, strict=False)
        except ValueError:
            raise ValueError("网段格式无效：" + token)
        return "%s/%s" % (net.network_address, net.netmask)
    try:
        return str(ipaddress.IPv4Address(token))
    except ValueError:
        raise ValueError("只接受 IPv4、地址段前缀或网段：" + token)


def _global_span(text):
    lines = text.splitlines(keepends=True)
    start = None
    for index, line in enumerate(lines):
        if line.strip().lower() == "[global]":
            start = index
            break
    if start is None:
        raise ValueError("smb.conf 没有 [global]")
    end = len(lines)
    for index in range(start + 1, len(lines)):
        stripped = lines[index].strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            end = index
            break
    return lines, start, end


def _global_key_value(line):
    body = line.split("#", 1)[0].split(";", 1)[0]
    if "=" not in body:
        return None, None
    key, value = body.split("=", 1)
    return key.strip().lower(), value.strip()


def read_global_hosts():
    text = SMB_CONF.read_text(encoding="utf-8")
    lines, start, end = _global_span(text)
    allow = []
    deny = []
    for line in lines[start + 1:end]:
        key, value = _global_key_value(line)
        if key == "hosts allow":
            allow = [part for part in value.replace(",", " ").split() if part]
        elif key == "hosts deny":
            deny = [part for part in value.replace(",", " ").split() if part]
    return allow, deny


def rewrite_global_hosts(text, allow, deny):
    if text and not text.endswith("\n"):
        text += "\n"
    lines, start, end = _global_span(text)
    kept = []
    for line in lines[start + 1:end]:
        key, _value = _global_key_value(line)
        if key in ("hosts allow", "hosts deny"):
            continue
        kept.append(line)
    insert = []
    if allow:
        insert.append("\thosts allow = %s\n" % ", ".join(allow))
    if deny:
        insert.append("\thosts deny = %s\n" % ", ".join(deny))
    if kept and not kept[-1].endswith("\n"):
        kept[-1] += "\n"
    return "".join(lines[:start + 1] + kept + insert + lines[end:])


def set_global_hosts(allow, deny):
    allow = normalize_host_list(allow)
    deny = normalize_host_list(deny)
    both = [token for token in allow if token in deny]
    if both:
        raise ValueError("同一地址不能同时在白名单和黑名单：" + "、".join(both))
    current_allow, current_deny = read_global_hosts()
    try:
        current_key = (normalize_host_list(current_allow), normalize_host_list(current_deny))
    except ValueError:
        current_key = None
    if current_key == (allow, deny):
        raise ValueError("名单没有变化")
    original = SMB_CONF.read_bytes()
    mode = stat.S_IMODE(SMB_CONF.stat().st_mode)
    updated = rewrite_global_hosts(original.decode("utf-8"), allow, deny)
    backup = snapshot("hosts-allow-deny")
    try:
        install_smb_text(updated, mode)
        reload_samba()
    except Exception:
        SMB_CONF.write_bytes(original)
        os.chmod(SMB_CONF, mode)
        try:
            reload_samba()
        except Exception:
            pass
        raise
    return "allow=%s deny=%s backup=%s" % (",".join(allow) or "-", ",".join(deny) or "-", backup)


def apply_share_path_acl(share_name, tokens):
    matches = [item for item in parse_testparm_shares() if item["name"] == share_name]
    if len(matches) != 1:
        return ""
    path = Path(matches[0].get("path") or "")
    if not path.is_dir():
        return ""
    done = []
    for token in tokens:
        if token.startswith("@"):
            spec = "g:" + token[1:]
        elif token.startswith(("+", "%")):
            spec = "g:" + token[1:]
        else:
            spec = "u:" + token
        p1 = run(["/usr/bin/setfacl", "-m", spec + ":rwx,m:rwx", str(path)])
        p2 = run(["/usr/bin/setfacl", "-d", "-m", spec + ":rwx,m:rwx", str(path)])
        if p1.returncode or p2.returncode:
            return " acl_fail=%s" % ((p1.stdout or "") + " " + (p2.stdout or "") or spec).strip()
        done.append(spec)
    return " acl=%s" % ",".join(done)


def change_share_access_many(share_name, tokens, grant, allow_restrict=False, writable=True):
    if not share_name or share_name.lower() in RESERVED_SHARES:
        raise ValueError("共享名不合法")
    matches = [item for item in parse_testparm_shares() if item["name"] == share_name]
    if len(matches) != 1:
        raise ValueError("共享不存在")
    seen = set()
    uniq = []
    for token in tokens or []:
        if not token or token.lower() in seen:
            continue
        seen.add(token.lower())
        uniq.append(token)
    if not uniq:
        raise ValueError("请至少选择一个用户或用户组")
    if len(uniq) > 64:
        raise ValueError("一次最多 64 个主体")
    if not grant:
        writable = False
    location = locate_share(share_name)
    if location == "managed":
        cp = managed_parser()
        current = lists_from_parser(cp, share_name)
    else:
        cp = None
        current = lists_from_section(SMB_CONF.read_text(encoding="utf-8"), share_name)
    updated = current
    restrict = bool(allow_restrict)
    applied = []
    skipped = []
    noop = {"该主体已在共享访问名单中", "访问名单中没有该主体"}
    for token in uniq:
        try:
            updated = mutate_access_lists(updated, token, grant, writable, restrict)
        except ValueError as exc:
            if str(exc) in noop:
                skipped.append(token)
                continue
            raise
        applied.append(token)
        restrict = False
    if not applied:
        if grant:
            raise ValueError("所选主体已在共享访问名单中")
        raise ValueError("访问名单中没有所选主体")
    safe_share = re.sub(r"[^a-zA-Z0-9_.-]+", "_", share_name)[:24]
    backup = snapshot("share-%s-%s-batch" % ("allow" if grant else "revoke", safe_share))
    if location == "managed":
        apply_managed_lists(cp, share_name, updated)
        save_managed(cp)
    else:
        original = SMB_CONF.read_bytes()
        mode = stat.S_IMODE(SMB_CONF.stat().st_mode)
        text = rewrite_share_section(original.decode("utf-8"), share_name, updated)
        try:
            install_smb_text(text, mode)
            reload_samba()
        except Exception:
            SMB_CONF.write_bytes(original)
            os.chmod(SMB_CONF, mode)
            try:
                reload_samba()
            except Exception:
                pass
            raise
    extra = ""
    if grant and writable:
        extra = apply_share_path_acl(share_name, applied)
    return "share=%s subjects=%s grant=%s skipped=%s backup=%s%s" % (
        share_name, ",".join(applied), "yes" if grant else "no", ",".join(skipped) or "-", backup, extra)


def acl_change_many(path, tokens, grant):
    path = Path(path)
    if not path.exists() or not path.is_dir():
        raise ValueError("目录不存在")
    seen = set()
    uniq = []
    for token in tokens or []:
        if not token or token.lower() in seen:
            continue
        seen.add(token.lower())
        uniq.append(token)
    if not uniq:
        raise ValueError("请至少选择一个用户或用户组")
    if len(uniq) > 64:
        raise ValueError("一次最多 64 个主体")
    safe = re.sub(r"[^a-zA-Z0-9_.-]+", "_", path.name)[:24]
    backup = snapshot("acl-%s-%s-batch" % ("grant" if grant else "revoke", safe))
    done = []
    for token in uniq:
        if grant:
            p1 = run(["/usr/bin/setfacl", "-m", token + ":rwx,m:rwx", str(path)])
            p2 = run(["/usr/bin/setfacl", "-d", "-m", token + ":rwx,m:rwx", str(path)])
        else:
            p1 = run(["/usr/bin/setfacl", "-x", token, str(path)])
            p2 = run(["/usr/bin/setfacl", "-d", "-x", token, str(path)])
        if p1.returncode or p2.returncode:
            detail = (p1.stdout + " " + p2.stdout).strip()
            msg = "%s：%s" % (token, detail)
            if done:
                msg = "已完成 %s；失败于 %s" % (",".join(done), msg)
            raise RuntimeError(msg)
        done.append(token)
    return "path=%s subjects=%s backup=%s" % (path, ",".join(done), backup)


def change_share_access(share_name, kind, subject, grant, allow_restrict=False, writable=True):
    if not share_name or share_name.lower() in RESERVED_SHARES:
        raise ValueError("共享名不合法")
    matches = [item for item in parse_testparm_shares() if item["name"] == share_name]
    if len(matches) != 1:
        raise ValueError("共享不存在")
    token = access_token(kind, subject, require_exists=grant, allow_protected=True)
    if not grant:
        writable = False
    location = locate_share(share_name)
    if location == "managed":
        cp = managed_parser()
        current = lists_from_parser(cp, share_name)
    else:
        cp = None
        current = lists_from_section(SMB_CONF.read_text(encoding="utf-8"), share_name)
    updated = mutate_access_lists(current, token, grant, writable, allow_restrict)
    safe_share = re.sub(r"[^a-zA-Z0-9_.-]+", "_", share_name)[:24]
    safe_token = re.sub(r"[^a-zA-Z0-9_.@-]+", "_", token)[:24]
    backup = snapshot("share-%s-%s-%s" % ("allow" if grant else "revoke", safe_share, safe_token))
    if location == "managed":
        apply_managed_lists(cp, share_name, updated)
        save_managed(cp)
    else:
        original = SMB_CONF.read_bytes()
        mode = stat.S_IMODE(SMB_CONF.stat().st_mode)
        text = rewrite_share_section(original.decode("utf-8"), share_name, updated)
        try:
            install_smb_text(text, mode)
            reload_samba()
        except Exception:
            SMB_CONF.write_bytes(original)
            os.chmod(SMB_CONF, mode)
            try:
                reload_samba()
            except Exception:
                pass
            raise
    extra = ""
    if grant and writable:
        extra = apply_share_path_acl(share_name, [token])
    return "share=%s subject=%s grant=%s backup=%s%s" % (share_name, token, "yes" if grant else "no", backup, extra)


def change_share_access_interactive(grant=True):
    print_shares()
    share_name = input("共享名：").strip()
    matches = [item for item in parse_testparm_shares() if item["name"] == share_name]
    if len(matches) != 1:
        print("共享不存在。")
        return
    kind = input("主体类型 user/group [group]：").strip().lower() or "group"
    raw = input("用户名或组名（多个用逗号分隔）：").strip()
    names = []
    seen = set()
    for part in raw.replace("，", ",").split(","):
        name = part.strip()
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        names.append(name)
    if not names:
        print("请至少填写一个名称。")
        return
    try:
        tokens = [access_token(kind, name, require_exists=grant, allow_protected=True) for name in names]
    except ValueError as exc:
        print(exc)
        return
    unrestricted = not matches[0].get("valid_users")
    writable = True
    if grant and unrestricted:
        print("该共享当前未限制访问主体。加入后，只有名单中的用户能连接。")
        phrase = "RESTRICT-SHARE " + share_name
    elif grant:
        right = input("权限 读写/只读 [读写]：").strip() or "读写"
        writable = right not in ("只读", "read", "readonly")
        print("计划：允许 %s 以%s访问共享 [%s]。读写会写入 write list，并给目录 ACL rwx。" % ("、".join(tokens), "读写" if writable else "只读", share_name))
        phrase = "ALLOW-SHARE " + share_name
    else:
        print("计划：从共享 [%s] 的访问名单移除 %s。不修改目录 ACL。" % (share_name, "、".join(tokens)))
        phrase = "REVOKE-SHARE " + share_name
    if not confirm_exact("确认后将备份、校验并重新加载 Samba。", phrase):
        print("已取消。")
        return
    action = "share-allow" if grant else "share-revoke"
    try:
        if len(tokens) == 1:
            detail = change_share_access(share_name, kind, names[0], grant, allow_restrict=bool(grant and unrestricted), writable=writable if grant else False)
        else:
            detail = change_share_access_many(share_name, tokens, grant, allow_restrict=bool(grant and unrestricted), writable=writable if grant else False)
    except Exception as exc:
        audit(action, "FAIL", str(exc))
        print("失败：" + str(exc))
        return
    audit(action, detail=detail)
    print("共享访问名单已更新。")
    print(detail)


def referenced_paths():
    result = set()
    for s in parse_testparm_shares():
        if s["path"]:
            try:
                result.add(str(Path(s["path"]).resolve()))
            except OSError:
                result.add(s["path"])
    return result


def quarantine_directory():
    raw = input("要隔离的目录路径：").strip()
    try:
        path = safe_share_path(raw)
    except Exception as e:
        print(e)
        return
    if not path.exists() or not path.is_dir() or path.is_symlink():
        print("目录不存在、不是普通目录或是符号链接。")
        return
    if str(path.resolve()) in referenced_paths():
        print("拒绝隔离：目录仍被 Samba 共享引用。请先移除共享配置。")
        return
    print("不会删除数据；目录会被移动到共享根目录下的 .quarantine。")
    if not confirm_exact("客户端将无法通过原路径访问。", f"QUARANTINE {path.name}"):
        print("已取消。")
        return
    backup = snapshot(f"directory-quarantine-{path.name}")
    qroot = SHARE_ROOT / ".quarantine"
    qroot.mkdir(mode=0o700, exist_ok=True)
    os.chmod(qroot, 0o700)
    target = qroot / f"{stamp()}-{path.name}"
    os.rename(path, target)
    audit("directory-quarantine", detail=f"source={path} target={target} backup={backup}")
    print(f"已隔离到：{target}")


def acl_change(grant=True):
    raw = input("目录路径：").strip()
    try:
        path = safe_share_path(raw)
    except Exception as e:
        print(e)
        return
    if not path.exists() or not path.is_dir():
        print("目录不存在。")
        return
    kind = input("主体类型 user/group [group]：").strip().lower() or "group"
    if kind not in ("user", "group"):
        print("类型无效。")
        return
    raw_names = input("用户名或组名（多个用逗号分隔）：").strip()
    names = []
    seen = set()
    for part in raw_names.replace("，", ",").split(","):
        name = part.strip()
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        names.append(name)
    if not names:
        print("请至少填写一个名称。")
        return
    for name in names:
        if kind == "user" and not get_user(name):
            print("用户不存在：" + name)
            return
        if kind == "group" and not get_group(name):
            print("用户组不存在：" + name)
            return
    tokens = [("u:" if kind == "user" else "g:") + name for name in names]
    action = "GRANT" if grant else "REVOKE"
    print("计划：%s %s。不会递归改写现有文件，也不修改谁能连接共享。" % (
        "授予 rwx 及默认 ACL" if grant else "移除访问 ACL 和默认 ACL",
        "、".join(tokens)))
    if len(names) == 1:
        phrase = "%s-ACL %s" % (action, names[0])
    else:
        phrase = "%s-ACL-BATCH %s" % (action, path.name)
    if not confirm_exact("仅修改所选目录本身和默认 ACL。", phrase):
        print("已取消。")
        return
    try:
        detail = acl_change_many(path, tokens, grant)
    except Exception as exc:
        audit("acl-%s" % action.lower(), "FAIL", str(exc))
        print("ACL 操作失败：" + str(exc))
        return
    audit("acl-%s" % action.lower(), detail=detail)
    print("ACL 已更新。")
    print(detail)


def inspect_directory():
    raw = input("目录路径：").strip()
    try:
        path = safe_share_path(raw)
    except Exception as e:
        print(e)
        return
    if not path.exists():
        print("路径不存在。")
        return
    st = path.stat()
    print(f"path={path}")
    print(f"mode={stat.S_IMODE(st.st_mode):04o} owner={st.st_uid}:{st.st_gid}")
    print(run(["/usr/bin/getfacl", "-p", str(path)]).stdout)


def smb_service_status():
    # 兼容 RHEL/CentOS (smb) 与 Debian/Ubuntu (smbd) 服务名
    for svc in ("smb", "smbd"):
        p = run(["/usr/bin/systemctl", "is-active", svc])
        if p.returncode == 0:
            state = p.stdout.strip() or "active"
            return True, f"{svc} ({state})", state
    p = run(["/usr/bin/systemctl", "is-active", "smb"])
    state = p.stdout.strip() or "inactive"
    return False, state, state


def system_check():
    checks = []
    checks.append(("root", os.geteuid() == 0, str(os.geteuid())))
    checks.append(("smb.conf", SMB_CONF.exists(), str(SMB_CONF)))
    checks.append(("share root", SHARE_ROOT.is_dir(), str(SHARE_ROOT)))
    ok_sr, sr_msg = validate_non_root_dir(str(SHARE_ROOT), "共享根目录")
    checks.append(("share root location", ok_sr, sr_msg))
    for binary in ["/usr/bin/pdbedit", "/usr/bin/smbpasswd", "/usr/bin/testparm",
                   "/usr/bin/setfacl", "/usr/bin/getfacl", "/usr/sbin/useradd",
                   "/usr/sbin/groupadd"]:
        checks.append((binary, os.path.exists(binary), ""))
    tp = run(["/usr/bin/testparm", "-s", "--suppress-prompt"])
    checks.append(("testparm", tp.returncode == 0, tp.stdout.strip().splitlines()[-1] if tp.stdout.strip() else ""))
    smb_ok, smb_detail, _ = smb_service_status()
    checks.append(("smb service", smb_ok, smb_detail))
    rr = recycle_root()
    checks.append(("recycle", rr.is_dir(), str(rr)))
    for name, ok, detail in checks:
        print(f"[{'OK' if ok else 'FAIL'}] {name} {detail}")
    return all(x[1] for x in checks)


def show_audit():
    if not AUDIT_LOG.exists():
        print("尚无审计日志。")
        return
    lines = AUDIT_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
    print("\n".join(lines[-100:]))


def print_hosts():
    allow, deny = read_global_hosts()
    print("白名单 hosts allow：")
    print("  " + ("、".join(allow) if allow else "（未设置，不按来源限制）"))
    print("黑名单 hosts deny：")
    print("  " + ("、".join(deny) if deny else "（未设置）"))
    print("白名单为空表示不限制来源。冲突时白名单优先。127.0.0.1 默认允许，除非写入黑名单。")
    print("修改的是整个 Samba 文件服务，不是单个共享。管理网页走 HTTPS，不会因这份名单而打不开。")


def hosts_edit(side, action):
    allow, deny = [list(items) for items in read_global_hosts()]
    try:
        allow = normalize_host_list(allow)
        deny = normalize_host_list(deny)
    except ValueError as exc:
        print("当前配置里有无法识别的地址：" + str(exc))
        return
    current = (list(allow), list(deny))
    target = allow if side == "allow" else deny
    label = "白名单" if side == "allow" else "黑名单"
    if action == "clear":
        if not target:
            print(label + "已经是空的。")
            return
        del target[:]
    else:
        raw = input("地址或地址段（多个用逗号分隔）：").strip()
        try:
            picked = normalize_host_list(raw)
        except ValueError as exc:
            print(exc)
            return
        if not picked:
            print("没有可处理的地址。")
            return
        if action == "add":
            for token in picked:
                if token not in target:
                    target.append(token)
        elif action == "remove":
            target[:] = [token for token in target if token not in picked]
        else:
            print("操作无效。")
            return
    both = [token for token in allow if token in deny]
    if both:
        print("同一地址不能同时在白名单和黑名单：" + "、".join(both))
        return
    if (allow, deny) == current:
        print("名单没有变化。")
        return
    print("保存后的白名单：" + ("、".join(allow) or "（空，不按来源限制）"))
    print("保存后的黑名单：" + ("、".join(deny) or "（空）"))
    if not confirm_exact("将备份、校验并重新加载整个 Samba 服务。", "APPLY-HOSTS"):
        print("已取消。")
        return
    try:
        detail = set_global_hosts(allow, deny)
    except Exception as exc:
        audit("hosts-allow-deny", "FAIL", str(exc))
        print("失败：" + str(exc))
        return
    audit("hosts-allow-deny", detail=detail)
    print("IP 访问名单已更新。")
    print(detail)


def hosts_menu():
    items = {
        "1": ("查看当前白名单和黑名单", print_hosts),
        "2": ("添加白名单地址", lambda: hosts_edit("allow", "add")),
        "3": ("移除白名单地址", lambda: hosts_edit("allow", "remove")),
        "4": ("添加黑名单地址", lambda: hosts_edit("deny", "add")),
        "5": ("移除黑名单地址", lambda: hosts_edit("deny", "remove")),
        "6": ("清空白名单", lambda: hosts_edit("allow", "clear")),
        "7": ("清空黑名单", lambda: hosts_edit("deny", "clear")),
    }
    submenu("Samba IP 访问控制", items)


def users_menu():
    items = {
        "1": ("查看用户", print_users),
        "2": ("创建 Linux + Samba 用户", create_user),
        "3": ("管理员重置 Samba 密码", reset_password),
        "4": ("设置自助中心邮箱", set_email),
        "5": ("停用用户", lambda: disable_enable_user(False)),
        "6": ("重新启用用户", lambda: disable_enable_user(True)),
        "7": ("办理用户离职（删除 Samba 口令并锁定 Linux 账号，不删文件）", retire_user),
        "8": ("仅删除 Samba 登录账号（保留 Linux 用户、权限和数据）", delete_samba_user_only),
        "9": ("调整用户主组", change_primary_group),
        "10": ("调整用户附加组", change_supplementary_groups_interactive),
        "11": ("删除 Linux 账号（先删 Samba 登录；共享文件保留为数字 UID）", delete_linux_user_account),
    }
    submenu("用户管理", items)


def groups_menu():
    items = {
        "1": ("查看用户组", print_groups),
        "2": ("创建用户组", create_group),
        "3": ("添加附加组成员（可一次填多个）", lambda: group_membership(True)),
        "4": ("移除附加组成员（可一次填多个）", lambda: group_membership(False)),
        "5": ("删除空且未引用的用户组", delete_group),
        "6": ("将用户设为该组主组成员（可一次填多个）", lambda: group_primary_membership(True)),
        "7": ("迁出该组主组成员到另一主组（可一次填多个）", lambda: group_primary_membership(False)),
    }
    submenu("用户组管理", items)


def dirs_menu():
    items = {
        "1": ("查看 Samba 共享", print_shares),
        "2": ("创建目录（可同时创建组限制共享）", create_directory_share),
        "3": ("移除本工具创建的共享（保留数据）", remove_managed_share),
        "4": ("查看目录权限/ACL", inspect_directory),
        "5": ("授予用户/组目录 ACL（可一次填多个）", lambda: acl_change(True)),
        "6": ("移除用户/组目录 ACL（可一次填多个）", lambda: acl_change(False)),
        "7": ("隔离未被共享引用的目录（不删除）", quarantine_directory),
        "8": ("允许用户/组访问共享（可一次填多个）", lambda: change_share_access_interactive(True)),
        "9": ("取消用户/组访问共享（可一次填多个）", lambda: change_share_access_interactive(False)),
        "10": ("删除没有任何文件的共享目录", delete_empty_share_interactive),
    }
    submenu("目录与共享管理", items)


def submenu(title, items):
    while True:
        print(f"\n=== {title} ===")
        key_width = max(len(str(k)) for k in items)
        for key, (label, _) in items.items():
            print("[%s] %s" % (str(key).rjust(key_width), label))
        print("[0] 返回")
        choice = input("请选择：").strip()
        if choice == "0":
            return
        item = items.get(choice)
        if not item:
            print("无效选择。")
            continue
        try:
            item[1]()
        except KeyboardInterrupt:
            print("\n已取消。")
        except Exception as e:
            audit("unhandled", "FAIL", str(e))
            print("操作失败：" + str(e))


COPY_OF_RE = re.compile(r"^Copy #(\d+) of (.+)$")
DEFAULT_RECYCLE_RETENTION_DAYS = 90


def format_size(n):
    n = int(n or 0)
    units = ("B", "KB", "MB", "GB", "TB")
    size = float(n)
    idx = 0
    while size >= 1024 and idx < 4:
        size /= 1024.0
        idx += 1
    if idx == 0:
        return "%d B" % n
    if size >= 100 or abs(size - round(size)) < 0.05:
        return "%d %s" % (int(round(size)), units[idx])
    return "%.1f %s" % (size, units[idx])


def dir_usage_bytes(path):
    path = Path(path)
    if not path.exists():
        return None
    p = run(["/usr/bin/du", "-x", "-s", "-B1", str(path)], timeout=120)
    if p.returncode != 0:
        raise RuntimeError((p.stdout or "").strip() or "du 失败")
    lines = [line for line in (p.stdout or "").splitlines() if line.strip()]
    if not lines:
        raise RuntimeError("du 没有输出")
    return int(lines[-1].split()[0])


def storage_overview():
    root = SHARE_ROOT
    vol = shutil.disk_usage(str(root))
    path_names = {}
    for item in parse_testparm_shares():
        raw = (item.get("path") or "").strip()
        if not raw:
            continue
        try:
            key = str(Path(raw).resolve())
        except Exception:
            key = raw
        names = path_names.setdefault(key, [])
        if item["name"] not in names:
            names.append(item["name"])
    try:
        recycle = str(recycle_root())
    except Exception:
        recycle = str(root / "recycle")
    targets = []
    seen = set()
    if root.is_dir() and str(root) != "/":
        children = []
        for child in root.iterdir():
            if child.is_symlink() or not child.is_dir():
                continue
            children.append(child)
        children.sort(key=lambda item: item.name.lower())
        for child in children:
            try:
                key = str(child.resolve())
            except Exception:
                continue
            if key in seen:
                continue
            seen.add(key)
            names = path_names.get(key, [])
            if key == recycle:
                kind = "recycle"
                label = "回收站"
            elif names:
                kind = "share"
                label = "、".join(names)
            else:
                kind = "dir"
                label = child.name
            targets.append({
                "label": label,
                "name": child.name,
                "path": key,
                "kind": kind,
                "shares": names,
            })
    for key, names in path_names.items():
        if key in seen:
            continue
        pth = Path(key)
        if pth.is_symlink() or not pth.is_dir():
            continue
        seen.add(key)
        targets.append({
            "label": "、".join(names),
            "name": pth.name,
            "path": key,
            "kind": "recycle" if key == recycle else "share",
            "shares": names,
        })
    if recycle not in seen:
        rp = Path(recycle)
        if rp.is_dir() and not rp.is_symlink():
            targets.append({
                "label": "回收站",
                "name": rp.name,
                "path": recycle,
                "kind": "recycle",
                "shares": [],
            })
    dirs = []
    for item in targets:
        row = dict(item)
        try:
            used = dir_usage_bytes(item["path"])
        except Exception:
            used = None
        if used is None:
            row.update({"used": 0, "used_label": "—", "ok": False})
        else:
            row.update({"used": used, "used_label": format_size(used), "ok": True})
        dirs.append(row)
    recycle_used = sum(row["used"] for row in dirs if row.get("ok") and row.get("kind") == "recycle")
    shares_used = sum(row["used"] for row in dirs if row.get("ok") and row.get("kind") != "recycle")
    for row in dirs:
        if row.get("ok"):
            row["pct_volume"] = round(100.0 * row["used"] / vol.total, 2) if vol.total else 0.0
            base = recycle_used if row.get("kind") == "recycle" else shares_used
            row["pct_shares"] = round(100.0 * row["used"] / base, 2) if base else 0.0
        else:
            row["pct_volume"] = 0.0
            row["pct_shares"] = 0.0
    dirs.sort(key=lambda item: item.get("used") or 0, reverse=True)
    return {
        "volume_path": str(root),
        "volume_total": vol.total,
        "volume_used": vol.used,
        "volume_free": vol.free,
        "volume_total_label": format_size(vol.total),
        "volume_used_label": format_size(vol.used),
        "volume_free_label": format_size(vol.free),
        "volume_pct": round(100.0 * vol.used / vol.total, 1) if vol.total else 0.0,
        "shares_used": shares_used,
        "shares_used_label": format_size(shares_used),
        "shares_pct_volume": round(100.0 * shares_used / vol.total, 1) if vol.total else 0.0,
        "recycle_used": recycle_used,
        "recycle_used_label": format_size(recycle_used),
        "recycle_pct_volume": round(100.0 * recycle_used / vol.total, 1) if vol.total else 0.0,
        "dirs": dirs,
    }


def print_storage():
    data = storage_overview()
    print("数据盘 %s  已用 %s / %s（%s%%）  剩余 %s" % (
        data["volume_path"], data["volume_used_label"], data["volume_total_label"],
        data["volume_pct"], data["volume_free_label"]))
    print("共享目录合计 %s（不含回收站），占数据盘 %s%%" % (data["shares_used_label"], data["shares_pct_volume"]))
    print("回收站 %s，占数据盘 %s%%" % (data["recycle_used_label"], data["recycle_pct_volume"]))
    share_rows = []
    rec_rows = []
    for item in data["dirs"]:
        vol_pct = ("%.2f%%" % item["pct_volume"]) if item.get("ok") else "—"
        share_pct = ("%.2f%%" % item["pct_shares"]) if item.get("ok") else "—"
        if item.get("kind") == "recycle":
            rec_rows.append([item["label"], item["path"], item["used_label"], vol_pct])
        else:
            share_rows.append([item["label"], item["path"], item["used_label"], share_pct, vol_pct])
    print("\n=== 共享目录 ===")
    print_table(["目录", "路径", "已用", "占共享合计", "占数据盘"], share_rows)
    print("\n=== 回收站 ===")
    print_table(["目录", "路径", "已用", "占数据盘"], rec_rows)


def recycle_root():
    raw = CFG.get("recycle_root") or str(SHARE_ROOT / "recycle")
    return Path(str(raw)).resolve()


def recycle_retention_days():
    try:
        n = int(CFG.get("recycle_retention_days", DEFAULT_RECYCLE_RETENTION_DAYS))
    except (TypeError, ValueError):
        n = DEFAULT_RECYCLE_RETENTION_DAYS
    if n < 0:
        n = 0
    if n > 3650:
        n = 3650
    return n


def save_config(data):
    text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    tmp = CONFIG_FILE.with_name("config.json.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(CONFIG_FILE)
    os.chmod(CONFIG_FILE, 0o600)
    CFG.clear()
    CFG.update(data)


def set_recycle_retention_days(days):
    try:
        n = int(days)
    except (TypeError, ValueError):
        raise ValueError("保留天数不合法")
    if n < 0 or n > 3650:
        raise ValueError("保留天数应在 0 到 3650 之间")
    data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    data["recycle_root"] = str(data.get("recycle_root") or recycle_root())
    data["recycle_retention_days"] = n
    save_config(data)
    audit("recycle-retention", "OK", "days=%s" % n)
    return n


def original_recycle_name(name):
    match = COPY_OF_RE.match(name)
    return match.group(2) if match else name


def recycle_version(name):
    match = COPY_OF_RE.match(name)
    return int(match.group(1)) if match else 0


def recycle_item_path(rel):
    root = recycle_root()
    raw = str(rel or "").replace("\\", "/").strip().lstrip("/")
    if not raw:
        raise ValueError("回收站条目无效")
    parts = Path(raw).parts
    if ".." in parts or not parts:
        raise ValueError("回收站条目无效")
    path = (root / raw).resolve()
    try:
        path.relative_to(root)
    except ValueError:
        raise ValueError("回收站条目无效")
    return path


def list_recycle_items():
    root = recycle_root()
    items = []
    if not root.is_dir():
        return items
    root_resolved = root.resolve()
    for dirpath, dirnames, filenames in os.walk(str(root_resolved), followlinks=False):
        base = Path(dirpath)
        keep = []
        for name in dirnames:
            child = base / name
            if child.is_symlink():
                continue
            try:
                child.resolve().relative_to(root_resolved)
            except Exception:
                continue
            keep.append(name)
        dirnames[:] = keep
        try:
            rel_dir = base.resolve().relative_to(root_resolved)
        except Exception:
            dirnames[:] = []
            continue
        parts = rel_dir.parts
        if not parts:
            continue
        user = parts[0]
        inner = Path(*parts[1:]) if len(parts) > 1 else Path()
        for name in filenames:
            fp = base / name
            if fp.is_symlink() or not fp.is_file():
                continue
            try:
                st = fp.stat()
            except OSError:
                continue
            rel = str((rel_dir / name).as_posix())
            orig_name = original_recycle_name(name)
            orig_rel = str((inner / orig_name).as_posix()) if str(inner) != "." else orig_name
            items.append({
                "rel": rel,
                "user": user,
                "name": orig_name,
                "recycle_name": name,
                "orig_rel": orig_rel.replace("\\", "/"),
                "deleted_at": dt.datetime.fromtimestamp(st.st_ctime).strftime("%Y-%m-%d %H:%M:%S"),
                "deleted_ts": int(st.st_ctime),
                "size": st.st_size,
                "size_label": format_size(st.st_size),
                "version": recycle_version(name),
            })
    items.sort(key=lambda item: item["deleted_ts"], reverse=True)
    return items


def recycle_query(q="", user="", page=1, page_size=100):
    items = list_recycle_items()
    file_count = len(items)
    total_size = sum(item["size"] for item in items)
    days = recycle_retention_days()
    now_ts = dt.datetime.now().timestamp()
    cutoff = now_ts - days * 86400 if days > 0 else 0
    expired = sum(1 for item in items if days > 0 and item["deleted_ts"] < cutoff)
    users = sorted({item["user"] for item in items})
    q = str(q or "").strip().lower()
    user = str(user or "").strip()
    if user and user not in ("全部用户", "全部", ""):
        items = [item for item in items if item["user"] == user]
    if q:
        matched = []
        for item in items:
            hay = " ".join([
                item.get("deleted_at") or "",
                item.get("user") or "",
                item.get("orig_rel") or "",
                item.get("name") or "",
                item.get("rel") or "",
            ]).lower()
            if q in hay:
                matched.append(item)
        items = matched
    total = len(items)
    pages = max(1, (total + page_size - 1) // page_size) if total else 1
    try:
        page = int(page or 1)
    except (TypeError, ValueError):
        page = 1
    if page < 1:
        page = 1
    if page > pages:
        page = pages
    start = (page - 1) * page_size
    return {
        "items": items[start:start + page_size],
        "total": total,
        "page": page,
        "pages": pages,
        "page_size": page_size,
        "path": str(recycle_root()),
        "exists": recycle_root().is_dir(),
        "file_count": file_count,
        "size": total_size,
        "size_label": format_size(total_size),
        "retention_days": days,
        "expired": expired,
        "users": users,
    }


def recycle_expired_count(before_ts=None, days=None):
    if before_ts is None:
        if days is None:
            days = recycle_retention_days()
        days = int(days)
        if days <= 0:
            return 0
        before_ts = dt.datetime.now().timestamp() - days * 86400
    return sum(1 for item in list_recycle_items() if item["deleted_ts"] < before_ts)


def parse_purge_before(raw):
    text = str(raw or "").strip()
    if not text:
        raise ValueError("请指定清空截止时间")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            value = dt.datetime.strptime(text, fmt)
            break
        except ValueError:
            value = None
    if value is None:
        raise ValueError("时间格式应为 YYYY-MM-DD 或 YYYY-MM-DD HH:MM:SS")
    return value


def unique_restore_path(dest):
    dest = Path(dest)
    if not dest.exists():
        return dest
    parent, name = dest.parent, dest.name
    n = 1
    while n <= 9999:
        prefix = "恢复_" if n == 1 else "恢复_%d_" % n
        cand = parent / (prefix + name)
        if not cand.exists():
            return cand
        n += 1
    raise ValueError("目标目录同名文件过多，无法恢复")


def resolve_restore_dest(orig_rel, share_name=None):
    orig_rel = str(orig_rel or "").replace("\\", "/").lstrip("/")
    if not orig_rel or ".." in Path(orig_rel).parts:
        raise ValueError("原路径无效")
    shares = [item for item in parse_testparm_shares() if item.get("path")]
    if share_name:
        shares = [item for item in shares if item["name"] == share_name]
        if len(shares) != 1:
            raise ValueError("指定的共享不存在")
        return Path(shares[0]["path"]) / orig_rel, shares[0]["name"]
    scored = []
    for item in shares:
        share_path = Path(item["path"])
        dest = share_path / orig_rel
        parent = dest.parent
        score = 0
        if parent.is_dir():
            score += 4
        if parent.is_dir() and parent != share_path:
            score += 3
        if not dest.exists():
            score += 1
        if share_path.is_dir():
            score += 1
        scored.append((score, item["name"], dest))
    if not scored:
        raise ValueError("没有可用的共享路径，无法恢复")
    scored.sort(key=lambda item: item[0], reverse=True)
    best = scored[0][0]
    tops = [item for item in scored if item[0] == best and best >= 5]
    if len(tops) == 1:
        return tops[0][2], tops[0][1]
    if len(tops) > 1:
        names = "、".join(item[1] for item in tops)
        raise ValueError("多个共享都能对应这个路径（%s），无法自动恢复" % names)
    raise ValueError("找不到原共享目录，无法自动恢复")


def _prune_empty_dirs(start, root):
    root = Path(root).resolve()
    cur = Path(start).resolve()
    while True:
        try:
            cur.relative_to(root)
        except ValueError:
            break
        if cur == root:
            break
        try:
            nxt = cur.parent
            cur.rmdir()
            cur = nxt
        except OSError:
            break


def restore_recycle_item(rel, share_name=None):
    src = recycle_item_path(rel)
    root = recycle_root()
    if not src.is_file() or src.is_symlink():
        raise ValueError("回收站条目不存在或不是普通文件")
    rel_path = src.relative_to(root)
    parts = rel_path.parts
    if not parts:
        raise ValueError("回收站条目无效")
    user = parts[0]
    inner = Path(*parts[1:]) if len(parts) > 1 else Path(src.name)
    orig_name = original_recycle_name(src.name)
    orig_rel = str((inner.parent / orig_name).as_posix()) if len(parts) > 2 else orig_name
    if len(parts) == 2:
        orig_rel = orig_name
    elif len(parts) > 2:
        orig_rel = str((Path(*parts[1:-1]) / orig_name).as_posix())
    dest, share = resolve_restore_dest(orig_rel, share_name)
    dest.parent.mkdir(parents=True, exist_ok=True)
    final = unique_restore_path(dest)
    parent = src.parent
    try:
        src.rename(final)
    except OSError:
        shutil.move(str(src), str(final))
    _prune_empty_dirs(parent, root)
    audit("recycle-restore", "OK", "user=%s rel=%s dest=%s share=%s" % (user, rel, final, share))
    return "user=%s dest=%s share=%s" % (user, final, share)


def delete_recycle_item(rel):
    src = recycle_item_path(rel)
    root = recycle_root()
    if not src.is_file() or src.is_symlink():
        raise ValueError("回收站条目不存在或不是普通文件")
    rel_path = src.relative_to(root)
    user = rel_path.parts[0] if rel_path.parts else ""
    parent = src.parent
    src.unlink()
    _prune_empty_dirs(parent, root)
    audit("recycle-delete", "OK", "user=%s rel=%s" % (user, rel))
    return "user=%s rel=%s" % (user, rel)


def purge_recycle(before_ts=None, days=None, limit=None):
    if before_ts is None:
        if days is None:
            days = recycle_retention_days()
        days = int(days)
        if days <= 0:
            return {"deleted": 0, "errors": 0, "remaining_expired": 0, "message": "保留天数小于 1，未清空"}
        before_ts = dt.datetime.now().timestamp() - days * 86400
    before_ts = float(before_ts)
    deleted = 0
    errors = 0
    root = recycle_root()
    for item in list_recycle_items():
        if item["deleted_ts"] >= before_ts:
            continue
        if limit is not None and deleted >= int(limit):
            break
        try:
            src = recycle_item_path(item["rel"])
            if src.is_file() and not src.is_symlink():
                parent = src.parent
                src.unlink()
                _prune_empty_dirs(parent, root)
                deleted += 1
        except Exception:
            errors += 1
    remaining = recycle_expired_count(before_ts=before_ts)
    audit("recycle-purge", "OK" if errors == 0 else "FAIL", "deleted=%s errors=%s remaining=%s before=%s" % (
        deleted, errors, remaining, int(before_ts)))
    return {"deleted": deleted, "errors": errors, "remaining_expired": remaining}


def start_recycle_purge_job(before=None):
    script = str(BASE / "samba_admin.py")
    if before:
        subprocess.Popen(
            [sys.executable, script, "--purge-before", str(before)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        audit("recycle-purge", "OK", "started=background before=%s" % before)
        return "started=background before=%s" % before
    p = run(["/usr/bin/systemctl", "start", "--no-block", "samba-recycle-purge.service"])
    if p.returncode == 0:
        audit("recycle-purge", "OK", "started=systemd")
        return "started=systemd"
    subprocess.Popen(
        [sys.executable, script, "--purge-recycle"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    audit("recycle-purge", "OK", "started=background-fallback")
    return "started=background"


def print_recycle(limit=20):
    data = recycle_query(page=1, page_size=limit)
    print("回收站 %s  共 %s 个文件  %s  保留 %s 天  超期 %s" % (
        data["path"], data["file_count"], data["size_label"], data["retention_days"], data["expired"]))
    rows = [[item["deleted_at"], item["user"], item["orig_rel"], item["name"], item["size_label"]] for item in data["items"]]
    print_table(["删除时间", "用户", "原路径", "文件名", "大小"], rows)


def recycle_menu():
    while True:
        data = recycle_query(page=1, page_size=15)
        print("\n=== 回收站 ===")
        print("目录 %s" % data["path"])
        print("共 %s 个文件，%s，保留 %s 天，超期 %s 个" % (
            data["file_count"], data["size_label"], data["retention_days"], data["expired"]))
        print("[1] 查看最近文件")
        print("[2] 搜索")
        print("[3] 恢复（输入回收站相对路径）")
        print("[4] 彻底删除（输入回收站相对路径）")
        print("[5] 设置保留天数（0 表示不定时清空）")
        print("[6] 按保留策略清空超期文件")
        print("[7] 清空某个日期之前的文件")
        print("[0] 返回")
        choice = input("请选择：").strip()
        if choice == "0":
            return
        try:
            if choice == "1":
                print_recycle(30)
            elif choice == "2":
                q = input("关键字：").strip()
                found = recycle_query(q=q, page=1, page_size=30)
                rows = [[item["deleted_at"], item["user"], item["orig_rel"], item["name"], item["rel"]] for item in found["items"]]
                print("搜索到 %s 条" % found["total"])
                print_table(["删除时间", "用户", "原路径", "文件名", "回收站路径"], rows)
            elif choice == "3":
                rel = input("回收站相对路径：").strip()
                confirm_exact("请输入 RESTORE-RECYCLE 确认恢复", "RESTORE-RECYCLE")
                print(restore_recycle_item(rel))
            elif choice == "4":
                rel = input("回收站相对路径：").strip()
                confirm_exact("请输入 DELETE-RECYCLE 确认彻底删除", "DELETE-RECYCLE")
                print(delete_recycle_item(rel))
            elif choice == "5":
                raw = input("保留天数（1=按日，7=按周，30=按月，90=三个月，365=按年，0=不定时清空）：").strip()
                n = set_recycle_retention_days(raw)
                print("已保存保留天数：%s" % n)
            elif choice == "6":
                n = recycle_expired_count()
                print("超期文件 %s 个。保存策略不会立刻删除；这里会真正清空。" % n)
                confirm_exact("请输入 PURGE-RECYCLE 确认清空超期文件", "PURGE-RECYCLE")
                print(purge_recycle())
            elif choice == "7":
                raw = input("清空此日期之前（YYYY-MM-DD）：").strip()
                cutoff = parse_purge_before(raw)
                confirm_exact("请输入 PURGE-BEFORE %s 确认" % raw, "PURGE-BEFORE %s" % raw)
                print(purge_recycle(before_ts=cutoff.timestamp()))
            else:
                print("无效选择。")
        except KeyboardInterrupt:
            print("\n已取消。")
        except Exception as exc:
            audit("recycle", "FAIL", str(exc))
            print("操作失败：" + str(exc))


def menu():
    require_root()
    while True:
        print("\n============================================================")
        print(" Samba 用户、用户组、目录与共享安全管理工具")
        print(" 配置变更：先备份 -> testparm -> Samba reload")
        print(" 删除策略：用户默认停用；有文件的目录不删除；没有文件的共享目录可以删除")
        print("============================================================")
        print("[1] 用户管理")
        print("[2] 用户组管理")
        print("[3] 目录与共享管理")
        print("[4] 系统只读检查")
        print("[5] 最近 100 条审计日志")
        print("[6] Samba IP 访问控制")
        print("[7] 回收站")
        print("[0] 退出")
        choice = input("请选择：").strip()
        if choice == "1":
            users_menu()
        elif choice == "2":
            groups_menu()
        elif choice == "3":
            dirs_menu()
        elif choice == "4":
            system_check()
        elif choice == "5":
            show_audit()
        elif choice == "6":
            hosts_menu()
        elif choice == "7":
            recycle_menu()
        elif choice == "0":
            return
        else:
            print("无效选择。")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="只读环境检查")
    parser.add_argument("--list-users", action="store_true", help="只读列出用户")
    parser.add_argument("--list-groups", action="store_true", help="只读列出相关用户组")
    parser.add_argument("--list-shares", action="store_true", help="只读列出共享")
    parser.add_argument("--list-recycle", action="store_true", help="只读列出回收站最近文件")
    parser.add_argument("--list-storage", action="store_true", help="只读列出共享目录容量")
    parser.add_argument("--purge-recycle", action="store_true", help="按保留天数清空超期回收站文件")
    parser.add_argument("--purge-before", help="清空此时间之前的回收站文件，格式 YYYY-MM-DD")
    parser.add_argument("--recycle-retention", type=int, help="设置回收站保留天数")
    args = parser.parse_args()
    require_root()
    BASE.mkdir(parents=True, exist_ok=True)
    if args.check:
        raise SystemExit(0 if system_check() else 1)
    if args.list_users:
        print_users()
        return
    if args.list_groups:
        print_groups()
        return
    if args.list_shares:
        print_shares()
        return
    if args.list_recycle:
        print_recycle(30)
        return
    if args.list_storage:
        print_storage()
        return
    if args.recycle_retention is not None:
        print("保留天数=%s" % set_recycle_retention_days(args.recycle_retention))
        return
    if args.purge_before:
        cutoff = parse_purge_before(args.purge_before)
        result = purge_recycle(before_ts=cutoff.timestamp())
        print("deleted=%s errors=%s remaining=%s" % (result["deleted"], result["errors"], result["remaining_expired"]))
        return
    if args.purge_recycle:
        result = purge_recycle()
        print("deleted=%s errors=%s remaining=%s" % (result["deleted"], result["errors"], result["remaining_expired"]))
        return
    lock = LOCK_FILE.open("w")
    try:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("已有另一个交互式管理会话正在运行，请先退出该会话。")
    menu()


if __name__ == "__main__":
    main()
