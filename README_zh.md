# Synology DSM 7 Open vSwitch (OVS) 管理器 (`ovs_manager` v2.1.1)

[English](README.md) | **简体中文**

专为 **群晖 DSM 7.x** 设计的 **DSM 桌面原生窗口** Open vSwitch 管理、多网口虚拟交换机配置、断网自动容灾与开机持久化套件：**零额外开放端口**，完全复用 DSM 自身的 HTTPS/HTTP 端口、管理员登录鉴权与 CSRF 防护。

---

## 核心特性

- **双 Root 提权方案（随时自由切换）**
  - **方案 A：配合权限管理器 ([SimplePermissionManager](https://github.com/XPEnology-Community/SimplePermissionManager)) — 零 SSH 直连 Root**：
    - 安装并激活 SimplePermissionManager 后，在权限管理器的 **Package（套件）** 选项卡中勾选授权 `ovs_manager`；
    - 套件通过 `/usr/local/bin/spm-exec` 直接调用 `ovs_spm_exec.py` 以 Root 身份读写 OVS，**完全绕过后台守护进程**；
    - 授权后可在 **「初次安装设置」** 选项卡内一键部署开机持久化恢复服务（可选 `--restore-only` 纯 SPM 模式，或同时启用 24h 看门狗 Agent），全程免 SSH。
  - **方案 B：传统 SSH / 任务计划初始化脚本（Root Agent 常驻代理）**：
    - 不依赖第三方权限管理器；
    - 通过 SSH 或 DSM 任务计划（以 `root` 运行）执行一次 `sudo /var/packages/ovs_manager/target/bin/setup-root-agent.sh`，即可启动本地 Unix Socket Root 代理（含 24 小时多网关健康看门狗、120s 开机宽限期）与 `systemd` 开机恢复服务；
    - 支持 `--restore-only`（自动停用并清理旧 Agent）以及 `--uninstall`（彻底清理所有 systemd 服务、rc.d 兜底脚本与本地 Socket）。
- **多网口二层虚拟交换机模式**：
  - 提供一键组建向导与精细规则，将空闲物理网口（`eth1`、`eth2` 等）并入主管理网桥（`ovs_eth0` / `ovs_bond0`）；
  - 支持 VLAN `access` / `trunk` / `native-untagged` / `native-tagged`、自定义 MTU、自动清理物理口残留 IP、可选清理空闲原网桥及开机自动持久生效。
- **完整 OVS 拓扑与配置管理**：
  - 实时拓扑监控（兼容 Linux OVS `internal` 接口状态识别）、Internal VLAN 虚拟接口（支持静态 IP / 网关）、自定义网桥与 Fake Bridge（支持 STP 状态收敛）、网桥间 Patch 互联，以及受白名单严格保护的开机后置自定义命令（`ovs-vsctl` / `ovs-ofctl` / 安全 `ip` 子命令）。
- **深度网络重置 + 首次基准快照**：
  - 首次运行自动记录干净的 `baseline.json` 基准快照；
  - 支持按 `baseline.json`、群晖默认命名规则（`ethN ↔ ovs_ethN`）或仅清空配置（`config_only`）一键复位，同时自动保留健康检测与执行模式偏好；
  - 严格保护虚拟机与容器接口（`tap*`、`vnet*`、`veth*`、`fwbr*`、`fwln*`、`fwpr*`、`vif*`、`virbr*`、`docker*`、`ovs-system`）不被误删或改动。
- **多网关健康检测与断网自动回滚**：
  - 后台看门狗持续探测多个网关/IP（带开机宽限期与进程内并发互斥锁）；
  - 连续失联达阈值时自动先复位基准再回滚至 `last-good-config.json`（或直接按基准/规则重置），防止改坏管理口导致失联。
- **DSM 原生安全架构与多语言主题**：
  - 零额外开放 TCP 端口，复用 DSM 原生 `authenticate.cgi` + `administrators` 组校验 + `X-SYNO-TOKEN` CSRF 防护 + 内核级 `SO_PEERCRED` UID 校验；
  - 自动适配并支持手动切换 **简体中文 / English** 与 **浅色 / 深色 / 跟随系统** 主题（位于 **「初次安装设置」** 选项卡内），独立样式表不污染 DSM 套件中心。

---

## 安装与初始化

1. 在群晖 DSM 中开启 OVS：**控制面板 → 网络 → 网络界面 → 管理 → Open vSwitch 设置**。
2. 下载或自行构建 `.spk` 安装包（`dist/ovs_manager-2.1.1-noarch.spk`），在 **套件中心 → 手动安装** 中上传安装。
3. 从 DSM 主菜单打开 **OVS 管理器**，进入 **「初次安装设置」**，按需选择 **方案 A（权限管理器）** 或 **方案 B（SSH / 任务计划）** 完成授权。

### `setup-root-agent.sh` 命令行参数说明

```bash
# 完整部署：安装开机恢复服务 + 启动 Root Agent（含 24h 看门狗）
sudo /var/packages/ovs_manager/target/bin/setup-root-agent.sh

# 纯 SPM 模式：仅安装开机恢复服务（同时停止并清理此前安装的旧 Root Agent）
sudo /var/packages/ovs_manager/target/bin/setup-root-agent.sh --restore-only

# 卸载清理：停止并移除全部 systemd 服务单元、rc.d 兜底脚本与本地 Socket
sudo /var/packages/ovs_manager/target/bin/setup-root-agent.sh --uninstall
```

---

## 打包构建、本地预览与测试

### 构建 `.spk` 安装包（兼容 macOS 与 Linux）

```bash
./build_spk.sh
# 输出：dist/ovs_manager-2.1.1-noarch.spk
```

### 本地 Mock 预览模式

```bash
python3 package/bin/ovs_webui.py --mock --port 18480
# 浏览器访问 http://127.0.0.1:18480
```

### 运行自动化测试

```bash
python3 -m unittest package/tests/test_ovs_manager.py -v
```
