#!/bin/bash
# Synology DSM 7 OVS Manager - 一次性 Root 代理与开机持久化服务安装/卸载脚本 (v2.1.1)
# 支持参数：
#   无参数          : 安装开机恢复服务 + 启动 Root Agent 常驻代理（含 24h 健康检测看门狗）
#   --restore-only  : 仅安装开机持久化恢复服务，并停止/清理旧 Root Agent（适合纯 SPM 直连模式）
#   --uninstall     : 停止并彻底清理 systemd 服务、rc.d 兜底脚本与本地 Socket

set -e

RESTORE_ONLY=0
UNINSTALL=0
for arg in "$@"; do
  case "$arg" in
    --restore-only)
      RESTORE_ONLY=1
      ;;
    --uninstall)
      UNINSTALL=1
      ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "错误：请使用 root 权限运行本脚本（例如：sudo $0）" >&2
  exit 1
fi

PKG_DIR="/var/packages/ovs_manager/target"
VAR_DIR="/var/packages/ovs_manager/var"
SYSTEMD_DIR="/etc/systemd/system"
RCD_SCRIPT="/usr/local/etc/rc.d/S99ovs-manager.sh"

stop_and_remove_agent() {
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop ovs-manager-agent.service >/dev/null 2>&1 || true
    systemctl disable ovs-manager-agent.service >/dev/null 2>&1 || true
  fi
  rm -f "$SYSTEMD_DIR/ovs-manager-agent.service" /run/ovs-manager/agent.sock
}

if [ "$UNINSTALL" -eq 1 ]; then
  echo "[1/2] 停止并移除 OVS Manager systemd 服务..."
  stop_and_remove_agent
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop ovs-manager-restore.service >/dev/null 2>&1 || true
    systemctl disable ovs-manager-restore.service >/dev/null 2>&1 || true
  fi
  rm -f "$SYSTEMD_DIR/ovs-manager-restore.service" "$RCD_SCRIPT"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  echo "[2/2] 清理完成：所有 OVS Manager 后台代理与开机恢复服务已移除。"
  exit 0
fi

if [ ! -d "$PKG_DIR" ]; then
  echo "错误：未找到套件目录 $PKG_DIR，请先在套件中心安装 OVS Manager 套件。" >&2
  exit 1
fi

mkdir -p "$VAR_DIR" "$VAR_DIR/backups" /run/ovs-manager
# 确保套件用户 (ovs_manager) 与 DSM CGI (http) 均可配合读写配置目录，并设置目录 SGID
if id -u ovs_manager >/dev/null 2>&1; then
  chown -R ovs_manager "$VAR_DIR"
fi
if getent group http >/dev/null 2>&1; then
  chgrp -R http "$VAR_DIR"
  find "$VAR_DIR" -type d -exec chmod 2775 {} +
  find "$VAR_DIR" -type f -exec chmod 664 {} +
fi
chmod 755 "$PKG_DIR/ui/index.cgi" "$PKG_DIR/ui/api.cgi"
chmod 755 "$PKG_DIR/bin/"*.py "$PKG_DIR/bin/"*.sh

echo "[1/4] 安装开机恢复 systemd 服务单元..."
cp -f "$PKG_DIR/systemd/ovs-manager-restore.service" "$SYSTEMD_DIR/ovs-manager-restore.service"
chmod 644 "$SYSTEMD_DIR/ovs-manager-restore.service"

if [ "$RESTORE_ONLY" -eq 0 ]; then
  cp -f "$PKG_DIR/systemd/ovs-manager-agent.service" "$SYSTEMD_DIR/ovs-manager-agent.service"
  chmod 644 "$SYSTEMD_DIR/ovs-manager-agent.service"
else
  echo "    (--restore-only) 停止并移除此前已安装的 Root Agent 守护进程..."
  stop_and_remove_agent
fi

echo "[2/4] 安装 /usr/local/etc/rc.d/ 兜底启动脚本（仅在 systemd 未启用时生效）..."
mkdir -p /usr/local/etc/rc.d
cat <<'EOF' > "$RCD_SCRIPT"
#!/bin/sh
AGENT_PY="/var/packages/ovs_manager/target/bin/ovs_agent.py"
[ -x "$AGENT_PY" ] || exit 0
# 若 systemd 已启用 ovs-manager-restore.service，则由 systemd 接管，避免开机重复执行
if command -v systemctl >/dev/null 2>&1 && systemctl is-enabled --quiet ovs-manager-restore.service 2>/dev/null; then
  exit 0
fi
case "$1" in
  start)
    /usr/bin/python3 "$AGENT_PY" \
      --restore-boot \
      --config /var/packages/ovs_manager/var/ovs-config.json \
      --log /var/packages/ovs_manager/var/restore.log >/dev/null 2>&1 &
    ;;
esac
exit 0
EOF
chmod 755 "$RCD_SCRIPT"

echo "[3/4] 重载 systemd 并启用开机自启..."
systemctl daemon-reload
systemctl enable ovs-manager-restore.service

if [ "$RESTORE_ONLY" -eq 1 ]; then
  echo "[4/4] 已完成「仅开机恢复服务」部署（纯 SPM 直连模式，已停止/禁用 Agent 守护进程）。"
  exit 0
fi

systemctl enable ovs-manager-agent.service
systemctl restart ovs-manager-agent.service

echo "[4/4] 检查代理服务状态..."
sleep 1
systemctl is-active --quiet ovs-manager-agent.service && echo "成功：ovs-manager-agent.service 已运行（仅监听本地 Unix Socket，由内核 SO_PEERCRED UID 白名单鉴权）！"
echo "现在从 DSM 主菜单打开「OVS 管理器」即可在内嵌窗口中安全管理 OVS。"
