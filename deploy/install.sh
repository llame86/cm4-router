#!/usr/bin/env bash
# CM4 旁路由还原脚本 —— 在目标 CM4 上以 root 执行。
#   sudo bash deploy/install.sh            # 检查 + 部署
#   sudo bash deploy/install.sh --dry-run  # 只打印动作
#   sudo bash deploy/install.sh --force    # 覆盖已有的 core.yaml / controller-token
#   sudo bash deploy/install.sh --skip-mihomo
set -euo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DRY=0
FORCE=0
SKIP_MIHOMO=0
for arg in "$@"; do
  case $arg in
    --dry-run) DRY=1 ;;
    --force) FORCE=1 ;;
    --skip-mihomo) SKIP_MIHOMO=1 ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) echo "未知参数：$arg" >&2; exit 2 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "请用 root 执行（sudo bash $0）" >&2; exit 1; }
[ -d "$REPO/etc" ] || { echo "$REPO 不像仓库根目录" >&2; exit 1; }

STAMP=$(date +%Y%m%d-%H%M%S)
BACKUP=/var/backups/cm4-router-$STAMP
PANEL=/opt/cm4-panel
COREVAR=/var/lib/cm4-core
ETCCORE=/etc/cm4-panel
TOKEN=$ETCCORE/controller-token

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
note() { printf '    %s\n' "$*"; }
run() { if [ "$DRY" -eq 1 ]; then echo "    [dry] $*"; else "$@"; fi; }
backup() {
  [ -e "$1" ] || return 0
  run mkdir -p "$BACKUP$(dirname "$1")"
  run cp -a "$1" "$BACKUP$1"
  note "已备份 $1"
}

say "1/9 检查用户与目录"
id peng >/dev/null 2>&1 || { echo "缺少用户 peng（面板以该用户运行 X）" >&2; exit 1; }
getent group cm4core >/dev/null || run groupadd -r cm4core
id cm4core >/dev/null 2>&1 || run useradd -r -g cm4core -d "$COREVAR" -s /usr/sbin/nologin cm4core
run install -d -m 755 -o peng -g peng "$PANEL"
run install -d -m 755 -o root -g root /usr/local/sbin
run install -d -m 750 -o cm4core -g cm4core "$COREVAR"
run install -d -m 750 -o root -g cm4core "$ETCCORE"

say "2/9 面板程序 → $PANEL"
for f in panel.py subscription.py pairing.py miwifi.py index.html; do
  backup "$PANEL/$f"
  run install -m 644 -o peng -g peng "$REPO/opt/cm4-panel/$f" "$PANEL/$f"
done
backup "$PANEL/session.sh"
run install -m 755 -o peng -g peng "$REPO/opt/cm4-panel/session.sh" "$PANEL/session.sh"

say "3/9 系统脚本 → /usr/local/sbin"
for f in cm4-uplink cm4-route-policy; do
  backup "/usr/local/sbin/$f"
  run install -m 755 -o root -g root "$REPO/usr/local/sbin/$f" "/usr/local/sbin/$f"
done

say "4/9 systemd 单元"
for f in "$REPO"/etc/systemd/system/*.service "$REPO"/etc/systemd/system/*.timer; do
  backup "/etc/systemd/system/$(basename "$f")"
  run install -m 644 -o root -g root "$f" "/etc/systemd/system/$(basename "$f")"
done
run install -d -m 755 /etc/systemd/system/cm4-core.service.d
backup /etc/systemd/system/cm4-core.service.d/30-phone.conf
run install -m 644 "$REPO/etc/systemd/system/cm4-core.service.d/30-phone.conf" \
  /etc/systemd/system/cm4-core.service.d/30-phone.conf

say "5/9 dnsmasq / resolv.conf / sudoers"
backup /etc/dnsmasq.d/cm4-lan.conf
run install -m 644 -o root -g root "$REPO/etc/dnsmasq.d/cm4-lan.conf" /etc/dnsmasq.d/cm4-lan.conf
if [ -L /etc/resolv.conf ]; then
  note "/etc/resolv.conf 是符号链接，跳过（NetworkManager 侧应设 dns=none）"
else
  backup /etc/resolv.conf
  run install -m 644 -o root -g root "$REPO/etc/resolv.conf" /etc/resolv.conf
fi
backup /etc/sudoers.d/cm4-uplink
run install -m 440 -o root -g root "$REPO/etc/sudoers.d/cm4-uplink" /etc/sudoers.d/cm4-uplink
if [ "$DRY" -eq 0 ]; then
  visudo -cf /etc/sudoers.d/cm4-uplink >/dev/null && note "sudoers 语法 OK"
fi

say "6/9 NetworkManager 连接"
for f in "$REPO"/etc/NetworkManager/system-connections/*.nmconnection; do
  name=$(basename "$f" .nmconnection)
  if grep -q '__WIFI_PASSWORD__' "$f"; then
    note "跳过「$name」：psk 仍是占位符，请用面板或 sudo cm4-uplink save 重新保存"
    continue
  fi
  if grep -q '__UUID__' "$f"; then
    note "跳过「$name」：uuid 仍是占位符，先替换成 uuidgen 的值"
    continue
  fi
  backup "/etc/NetworkManager/system-connections/$name.nmconnection"
  run install -d -m 700 /etc/NetworkManager/system-connections
  run install -m 600 -o root -g root "$f" "/etc/NetworkManager/system-connections/$name.nmconnection"
done
run systemctl reload NetworkManager || true

say "7/9 mihomo 基础配置与 controller-token"
SECRET=""
if [ -s "$TOKEN" ] && [ "$FORCE" -eq 0 ]; then
  SECRET=$(tr -d '\r\n' < "$TOKEN")
  note "复用已有 $TOKEN"
else
  SECRET=$(openssl rand -hex 24)
  backup "$TOKEN"
  if [ "$DRY" -eq 1 ]; then echo "    [dry] 生成 controller-token"; else
    ( umask 077; printf '%s\n' "$SECRET" > "$TOKEN" )
    chown root:peng "$TOKEN"; chmod 640 "$TOKEN"
  fi
  note "已生成 controller-token（48 位 hex）"
fi
if [ -s "$ETCCORE/core.yaml" ] && [ "$FORCE" -eq 0 ]; then
  note "保留已有 $ETCCORE/core.yaml（--force 可覆盖）"
elif [ "$DRY" -eq 1 ]; then
  echo "    [dry] 写入 core.yaml（注入 secret）"
else
  backup "$ETCCORE/core.yaml"
  sed "s/__MIHOMO_SECRET__/$SECRET/" "$REPO/etc/cm4-panel/core.yaml" > "$ETCCORE/core.yaml"
  chown root:cm4core "$ETCCORE/core.yaml"; chmod 640 "$ETCCORE/core.yaml"
  note "已写入 core.yaml"
fi

say "8/9 运行期数据"
for f in subs-public.json auto-select.json; do
  [ -e "$COREVAR/$f" ] && continue
  run install -m 644 -o cm4core -g cm4core "$REPO/var/lib/cm4-core/$f" "$COREVAR/$f"
done
[ -e "$COREVAR/phone-runtime.yaml" ] || note "phone-runtime.yaml 缺失：首次由 cm4-core 的 ExecStartPre（subscription.py boot）生成"

if [ "$SKIP_MIHOMO" -eq 0 ] && [ ! -x "$PANEL/mihomo" ]; then
  say "8b/9 下载 mihomo（arm64-compatible）"
  if [ "$DRY" -eq 1 ]; then
    echo "    [dry] curl GitHub Releases → $PANEL/mihomo"
  else
    url=$(curl -fsSL --max-time 20 https://api.github.com/repos/MetaCubeX/mihomo/releases/latest \
      | grep -o 'https://[^"]*mihomo-linux-arm64-compatible-v[0-9.]*\.gz' | head -1 || true)
    if [ -z "$url" ]; then
      echo "无法获取 mihomo 下载地址；请手动下载放到 $PANEL/mihomo 并 chmod 755" >&2
    else
      note "$url"
      curl -fL --retry 3 -o /tmp/mihomo.gz "$url"
      gunzip -c /tmp/mihomo.gz > "$PANEL/mihomo"; rm -f /tmp/mihomo.gz
      chown root:root "$PANEL/mihomo"; chmod 755 "$PANEL/mihomo"
      "$PANEL/mihomo" -v || true
    fi
  fi
fi

say "9/9 启动服务"
run systemctl daemon-reload
run systemctl enable cm4-core cm4-panel dnsmasq
run systemctl enable --now cm4-route-policy.timer cm4-autoselect.timer cm4-sub-refresh.timer
run systemctl restart dnsmasq cm4-core
run systemctl restart cm4-panel

if [ "$DRY" -eq 0 ]; then
  say "结果"
  systemctl is-active cm4-core cm4-panel dnsmasq || true
  ip -4 -br addr show eth0 || true
  ip route show default || true
  [ -f /run/cm4-wired ] && note "cm4-wired: $(cat /run/cm4-wired)"
  echo
  note "备份目录：$BACKUP"
  note "没出口时：sudo cm4-uplink up <SSID>，或查 journalctl -u cm4-route-policy -n 20"
fi
