#!/bin/bash
set -euo pipefail
umask 077

src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
default_dest=/opt/samba-selfservice
default_share_root=/srv/smbdata
python_bin=/usr/bin/python3
cli_dest="${INSTALL_DIR:-}"
cli_share_root="${SHARE_ROOT:-}"
auto_yes=0

while [ $# -gt 0 ]; do
  case "$1" in
    --install-dir)
      cli_dest="${2:-}"
      shift 2
      ;;
    --share-root)
      cli_share_root="${2:-}"
      shift 2
      ;;
    -y|--yes)
      auto_yes=1
      shift
      ;;
    -h|--help)
      cat <<'EOF'
用法: bash install.sh [选项]

选项:
  --install-dir <路径>   程序安装目录（须为二级及以上目录，默认 /opt/samba-selfservice）
  --share-root <路径>    Samba 共享根目录（须为二级及以上目录，默认 /srv/smbdata）
  -y, --yes              对可选目录创建提示默认确认
  -h, --help             显示此帮助说明

注意: 请勿直接使用根目录 (/) 或在根目录下直接创建一级目录（如 /samba-selfservice、/smbdata）。
EOF
      exit 0
      ;;
    *)
      echo "[错误] 未知参数：$1（使用 --help 查看帮助）" >&2
      exit 1
      ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "[错误] 请使用 root 账号运行安装脚本。" >&2
  exit 1
fi

if [ -f /etc/systemd/system/samba-admin-web.service ] && grep -q gitlab /etc/systemd/system/samba-admin-web.service; then
  echo "这台机器已经在用现有管理服务。这个安装包只用于其他机器，已停止。"
  exit 1
fi

if [ ! -x "$python_bin" ]; then
  python_bin=$(command -v python3 || true)
fi
if [ -z "$python_bin" ] || [ ! -x "$python_bin" ]; then
  echo "[错误] 未找到 python3（需要 Python 3.9 或更高版本）。" >&2
  exit 1
fi
if ! "$python_bin" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)'; then
  echo "[错误] 当前 Python 版本过低，需要 Python 3.9 或更高版本。" >&2
  exit 1
fi

for cmd in pdbedit smbpasswd testparm setfacl getfacl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "[错误] 缺少必需命令：$cmd，请先安装 Samba 及 acl 工具包。" >&2
    exit 1
  fi
done
testparm -s >/dev/null

# 校验目录：禁止 /、禁止根下一级目录、禁止系统敏感目录
validate_target_dir() {
  local raw="$1"
  local label="$2"
  local check_src="${3:-0}"
  "$python_bin" - "$raw" "$label" "$src" "$check_src" <<'PY'
import os
import sys

raw, label, src_dir, check_src = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1"
forbidden = (
    "/bin", "/sbin", "/lib", "/lib64", "/usr", "/etc", "/boot",
    "/dev", "/proc", "/sys", "/run", "/root", "/home", "/tmp",
    "/var/tmp", "/lost+found",
)
text = raw.strip()
if not text or not text.startswith("/"):
    print(f"[错误] {label}必须是绝对路径（以 / 开头）。", file=sys.stderr)
    raise SystemExit(1)
if any(ord(ch) <= 32 for ch in text):
    print(f"[错误] {label}不能包含空格或控制字符。", file=sys.stderr)
    raise SystemExit(1)
raw_parts = [seg for seg in text.split("/") if seg]
if "." in raw_parts or ".." in raw_parts:
    print(f"[错误] {label}不能包含 . 或 .. 路径段。", file=sys.stderr)
    raise SystemExit(1)
norm = os.path.normpath(text)
if norm == "/":
    print(f"[错误] 禁止直接使用根目录 (/) 作为{label}。", file=sys.stderr)
    raise SystemExit(1)
parts = [seg for seg in norm.split("/") if seg]
if len(parts) < 2:
    print(
        f"[错误] 请勿在根目录 (/) 下直接使用一级目录 \"{norm}\" 作为{label}！\n"
        f"       请改为二级及以上目录（例如程序用 /opt/samba-selfservice，共享用 /srv/smbdata）。",
        file=sys.stderr,
    )
    raise SystemExit(1)
for prefix in forbidden:
    if norm == prefix or norm.startswith(prefix + "/"):
        print(
            f"[错误] 请勿将{label}放在系统或受保护目录 ({prefix}) 下（systemd 安全沙箱会拦截 /root、/home、/usr、/etc 等路径）。",
            file=sys.stderr,
        )
        raise SystemExit(1)
if check_src and os.path.normpath(src_dir) == norm:
    print(f"[错误] {label}不能与当前安装包所在目录 ({src_dir}) 相同。", file=sys.stderr)
    raise SystemExit(1)
print(norm)
PY
}

check_non_overlapping() {
  local dir_a="$1"
  local dir_b="$2"
  "$python_bin" - "$dir_a" "$dir_b" <<'PY'
import os
import sys

a = os.path.normpath(sys.argv[1])
b = os.path.normpath(sys.argv[2])
common = os.path.commonpath([a, b])
if common == a or common == b:
    print(
        f"[错误] 程序安装目录 ({a}) 与共享根目录 ({b}) 不能相同或互相嵌套包含，请分别使用独立目录。",
        file=sys.stderr,
    )
    raise SystemExit(1)
PY
}

cat <<'EOF'
============================================================
 Samba 服务管理中心 & 员工自助门户 安装向导
============================================================
重要提示（请勿在根目录下直接使用目录）：
  1. 请勿直接使用根目录 (/)，也不要在根目录下直接创建一级目录
     （例如不要使用 /samba-selfservice、/smbdata、/samba）。
  2. 请勿使用 /root、/home、/etc、/usr、/tmp 等系统受保护目录。
  3. 请使用二级及以上目录：
     - 程序安装目录推荐：/opt/samba-selfservice
     - 共享根目录推荐：  /srv/smbdata（或数据盘挂载点下子目录，如 /data/samba）
------------------------------------------------------------
EOF

if [ -n "$cli_dest" ]; then
  dest=$(validate_target_dir "$cli_dest" "程序安装目录" 1)
  echo "已指定程序安装目录：$dest"
elif [ -t 0 ] && [ "$auto_yes" -eq 0 ]; then
  while true; do
    read -r -p "请输入程序安装目录（请勿在根目录 / 下使用一级目录）[默认: $default_dest]: " input_dest
    input_dest="${input_dest:-$default_dest}"
    if dest=$(validate_target_dir "$input_dest" "程序安装目录" 1); then
      break
    fi
  done
else
  dest=$(validate_target_dir "$default_dest" "程序安装目录" 1)
  echo "使用默认程序安装目录：$dest"
fi

# 若目标已存在合法的 config.json，则优先读取其中的 share_root 作为默认值
if [ -s "$dest/admin/config.json" ]; then
  existing_sr=$("$python_bin" - "$dest/admin/config.json" <<'PY' || true
import json
import sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        print(str(json.load(f).get("share_root", "")).strip())
except Exception:
    pass
PY
)
  if [ -n "$existing_sr" ] && validated_sr=$(validate_target_dir "$existing_sr" "共享根目录" 0 2>/dev/null); then
    default_share_root="$validated_sr"
  fi
fi

if [ -n "$cli_share_root" ]; then
  share_root=$(validate_target_dir "$cli_share_root" "共享根目录" 0)
  check_non_overlapping "$dest" "$share_root"
  echo "已指定共享根目录：$share_root"
elif [ -t 0 ] && [ "$auto_yes" -eq 0 ]; then
  while true; do
    read -r -p "请输入 Samba 共享根目录（请勿在根目录 / 下创建共享目录）[默认: $default_share_root]: " input_sr
    input_sr="${input_sr:-$default_share_root}"
    if share_root=$(validate_target_dir "$input_sr" "共享根目录" 0) && check_non_overlapping "$dest" "$share_root"; then
      break
    fi
  done
else
  share_root=$(validate_target_dir "$default_share_root" "共享根目录" 0)
  check_non_overlapping "$dest" "$share_root"
  echo "使用默认共享根目录：$share_root"
fi

echo "------------------------------------------------------------"
echo "  程序安装目录：$dest"
echo "  共享根目录：  $share_root"
echo "  回收站目录：  $share_root/recycle"
echo "------------------------------------------------------------"

if [ ! -d "$share_root" ]; then
  create_sr="y"
  if [ -t 0 ] && [ "$auto_yes" -eq 0 ]; then
    read -r -p "共享根目录 $share_root 尚不存在，是否现在创建（含 recycle 回收站子目录）？ [Y/n]: " ans
    case "${ans:-Y}" in
      [Nn]*) create_sr="n" ;;
      *) create_sr="y" ;;
    esac
  fi
  if [ "$create_sr" = "y" ]; then
    mkdir -p "$share_root/recycle"
    chmod 755 "$share_root"
    chmod 1777 "$share_root/recycle"
    echo "已创建共享根目录 $share_root 及回收站目录 $share_root/recycle"
  else
    echo "已跳过创建 $share_root，请稍后确保数据盘挂载或手动创建该目录。"
  fi
elif [ ! -d "$share_root/recycle" ]; then
  mkdir -p "$share_root/recycle"
  chmod 1777 "$share_root/recycle"
fi

mkdir -p "$dest/app" "$dest/admin/backups" "$dest/admin/quarantine" "$dest/config" "$dest/scripts" "$dest/systemd" "$dest/web/cert"
chmod 700 "$dest" "$dest/app" "$dest/admin" "$dest/admin/backups" "$dest/admin/quarantine" "$dest/config" "$dest/scripts" "$dest/web" "$dest/web/cert"

cp -a "$src/app/samba_selfservice.py" "$dest/app/samba_selfservice.py"
cp -a "$src/admin/samba_admin.py" "$src/admin/samba_admin_web.py" "$src/admin/samba-admin" "$dest/admin/"
cp -a "$src/scripts/manage_admin_credentials.py" "$dest/scripts/"
cp -a "$src/systemd/samba-admin-web.service" "$src/systemd/samba-selfservice.service" "$src/systemd/samba-recycle-purge.service" "$src/systemd/samba-recycle-purge.timer" "$dest/systemd/"
cp -a "$src/web/nginx.standalone.conf" "$dest/web/"
cp -a "$src/config/users.example.json" "$src/config/smtp_config.example.json" "$src/config/admin_auth.example.json" "$dest/config/"
cp -a "$src/config/smb-audit.example.conf" "$src/config/samba-audit.rsyslog.example" "$dest/config/"
cp -a "$src/安装说明.md" "$dest/安装说明.md"

# 替换安装目录与 Python 解释器路径，并自动适配 smb.service / smbd.service
smb_unit="smb.service"
if ! systemctl list-unit-files smb.service 2>/dev/null | grep -q '^smb\.service' && systemctl list-unit-files smbd.service 2>/dev/null | grep -q '^smbd\.service'; then
  smb_unit="smbd.service"
fi

"$python_bin" - "$dest" "$python_bin" "$smb_unit" <<'PY'
import pathlib
import sys

dest, python_bin, smb_unit = sys.argv[1], sys.argv[2], sys.argv[3]
targets = [
    pathlib.Path(dest) / "systemd" / "samba-admin-web.service",
    pathlib.Path(dest) / "systemd" / "samba-selfservice.service",
    pathlib.Path(dest) / "systemd" / "samba-recycle-purge.service",
    pathlib.Path(dest) / "admin" / "samba-admin",
    pathlib.Path(dest) / "web" / "nginx.standalone.conf",
]
for fp in targets:
    text = fp.read_text(encoding="utf-8")
    text = text.replace("/opt/samba-selfservice", dest)
    if python_bin != "/usr/bin/python3":
        text = text.replace("/usr/bin/python3", python_bin)
    if smb_unit != "smb.service" and fp.suffix == ".service":
        text = text.replace("smb.service", smb_unit)
    fp.write_text(text, encoding="utf-8")
PY

chmod 700 "$dest/app/samba_selfservice.py" "$dest/admin/samba_admin.py" "$dest/admin/samba_admin_web.py" "$dest/admin/samba-admin" "$dest/scripts/manage_admin_credentials.py"

# 生成或更新 admin/config.json 中的安装目录和共享根目录配置
"$python_bin" - "$src/admin/config.example.json" "$dest/admin/config.json" "$dest" "$share_root" <<'PY'
import json
import os
import pathlib
import sys

example_file, target_file, dest, share_root = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
target = pathlib.Path(target_file)
if target.is_file() and target.stat().st_size > 0:
    data = json.loads(target.read_text(encoding="utf-8"))
    old_sr = str(data.get("share_root", "")).rstrip("/")
    old_rr = str(data.get("recycle_root", "")).rstrip("/")
    data["share_root"] = share_root
    if not old_rr or old_rr == f"{old_sr}/recycle":
        data["recycle_root"] = f"{share_root}/recycle"
else:
    data = json.loads(pathlib.Path(example_file).read_text(encoding="utf-8"))
    data["share_root"] = share_root
    data["recycle_root"] = f"{share_root}/recycle"

data["portal_users"] = f"{dest}/config/users.json"
data["backup_dir"] = f"{dest}/admin/backups"
target.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
os.chmod(target, 0o600)
PY

if [ ! -s "$dest/config/users.json" ]; then
  cp "$dest/config/users.example.json" "$dest/config/users.json"
fi
if [ ! -s "$dest/config/smtp_config.json" ]; then
  cp "$dest/config/smtp_config.example.json" "$dest/config/smtp_config.json"
fi
chmod 600 "$dest/admin/config.json" "$dest/config/users.json" "$dest/config/smtp_config.json"

install -m 600 "$dest/systemd/samba-selfservice.service" /etc/systemd/system/samba-selfservice.service
install -m 600 "$dest/systemd/samba-admin-web.service" /etc/systemd/system/samba-admin-web.service
install -m 600 "$dest/systemd/samba-recycle-purge.service" /etc/systemd/system/samba-recycle-purge.service
install -m 600 "$dest/systemd/samba-recycle-purge.timer" /etc/systemd/system/samba-recycle-purge.timer
install -m 700 "$dest/admin/samba-admin" /usr/local/sbin/samba-admin

"$python_bin" -m py_compile "$dest/app/samba_selfservice.py" "$dest/admin/samba_admin.py" "$dest/admin/samba_admin_web.py" "$dest/scripts/manage_admin_credentials.py"

if [ ! -s "$dest/config/admin_auth.json" ]; then
  "$python_bin" "$dest/scripts/manage_admin_credentials.py" --generate | tee /root/samba-admin-initial-password.txt
  chmod 600 /root/samba-admin-initial-password.txt "$dest/config/admin_auth.json"
  echo "初始管理员密码已写入 /root/samba-admin-initial-password.txt"
fi

systemctl daemon-reload
systemctl enable --now samba-selfservice.service
systemctl enable --now samba-admin-web.service
systemctl enable --now samba-recycle-purge.timer
echo "服务已启用（安装目录：$dest，共享根目录：$share_root）。"
echo "请按安装说明检查 PORTAL_SMB_HOST 与管理站域名，登录后可在管理中心「邮件设置」页配置并测试 SMTP 服务。本脚本不修改 smb.conf，也不安装面板。"
