#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
Synology DSM 7 Open vSwitch (OVS) Core Engine v2.1.1.

核心能力：
1. 实时采集 OVS 拓扑与全部物理网口（eth*/bond*）状态及当前归属网桥
2. 物理网口重新归属 / 空闲网口组建二层虚拟交换机（nic_bindings），幂等执行并支持开机持久化
3. 首次运行自动记录基准网络拓扑快照（baseline.json），支持按基准快照或群晖默认命名规则（ovs_ethN <-> ethN）
   完整重置网卡与网桥，同时严格保护 tap*/vnet*/veth* 等虚拟机/容器网卡不被删除或改动
4. 多网关连通性健康探测（ping），配合 Agent 看门狗在持续断网时自动回滚上一次配置或重置基准
"""

import copy
import datetime
import fcntl
import grp
import ipaddress
import json
import os
import pwd
import re
import shlex
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

APP_VERSION = "2.1.1"

IFACE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$")
TARGET_HOST_RE = re.compile(r"^[a-zA-Z0-9.:_-]{1,128}$")
VALID_VLAN_MODES = {"", "access", "trunk", "native-tagged", "native-untagged"}
ALLOWED_CUSTOM_BINS = {"ovs-vsctl", "ovs-ofctl", "ip"}
TRUSTED_BIN_DIRS = ("/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin")
ALLOWED_IP_SUBCMDS = {"link", "addr", "address", "route", "rule", "neigh", "neighbor"}
FORBIDDEN_IP_TOKENS = {"netns", "-b", "-batch", "--batch", "-force", "--force"}

# 群晖系统默认管理的 OVS 基础网桥与物理网口正则
SYNO_MANAGED_BRIDGE_RE = re.compile(r"^ovs_(eth|bond|wlan)\d+$")
PHYS_NIC_RE = re.compile(r"^(eth|bond)\d+$")
# 严格保护的虚拟机/容器虚拟端口（重置与清理时绝不删除或改动）
VM_PROTECTED_PORT_RE = re.compile(r"^(tap|vnet|veth|fwbr|fwln|fwpr|vif|virbr|docker|ovs-system)")

DEFAULT_CONFIG_PATH = os.environ.get(
    "OVS_MANAGER_CONFIG",
    "/var/packages/ovs_manager/var/ovs-config.json",
)
DEFAULT_LOG_PATH = os.environ.get(
    "OVS_MANAGER_LOG",
    "/var/packages/ovs_manager/var/restore.log",
)


def default_health_check() -> Dict[str, Any]:
    return {
        "enabled": False,
        "targets": [],
        "require_all_fail": True,
        "interval_sec": 15,
        "fail_threshold": 4,
        "ping_timeout_sec": 2,
        "action": "rollback_last",  # rollback_last | reset_baseline | reset_rule
        "cooldown_sec": 180,
    }


def default_config() -> Dict[str, Any]:
    return {
        "schema_version": 2,
        "updated_at": "",
        "settings": {
            "restore_on_boot": True,
            "wait_timeout_sec": 90,
            "wait_bridges": [],
            "stop_on_error": False,
            "exec_mode": "auto",  # auto | spm_direct | root_agent
            "health_check": default_health_check(),
        },
        "nic_bindings": [],
        "bridges": [],
        "ports": [],
        "patch_links": [],
        "custom_commands": [],
    }


def is_vm_protected_port(name: str) -> bool:
    return bool(VM_PROTECTED_PORT_RE.match((name or "").strip()))


def sanitize_single_line(text: Any, max_len: int = 200) -> str:
    """移除换行与控制字符，防止导出 Shell 脚本注释注入或日志伪造。"""
    cleaned = re.sub(r"[\r\n\x00-\x1f]+", " ", str(text or "")).strip()
    return cleaned[:max_len]


def clamp_ping_timeout(val: Any, default: int = 2) -> int:
    try:
        num = int(val)
    except (TypeError, ValueError):
        num = default
    return max(1, min(10, num))


def clamp_max_lines(val: Any, default: int = 200) -> int:
    try:
        num = int(val)
    except (TypeError, ValueError):
        num = default
    return max(1, min(2000, num))


def resolve_trusted_custom_cmd(tokens: List[str], idx: int) -> List[str]:
    """严格校验自定义命令：禁止任意路径绕过，并限制 ip 子命令白名单。"""
    raw_bin = tokens[0]
    if "/" in raw_bin:
        norm = os.path.normpath(raw_bin)
        if ".." in Path(raw_bin).parts or not os.path.isabs(norm):
            raise ValueError(f"第 {idx + 1} 条自定义命令路径 '{raw_bin}' 不合法：禁止相对路径或路径穿越")
        parent = os.path.dirname(norm)
        binary = os.path.basename(norm)
        if parent not in TRUSTED_BIN_DIRS or binary not in ALLOWED_CUSTOM_BINS:
            raise ValueError(
                f"第 {idx + 1} 条自定义命令 '{raw_bin}' 不在可信系统路径白名单中（仅允许标准系统路径下的 {', '.join(sorted(ALLOWED_CUSTOM_BINS))}）"
            )
    else:
        binary = raw_bin
        if binary not in ALLOWED_CUSTOM_BINS:
            raise ValueError(
                f"第 {idx + 1} 条自定义命令 '{binary}' 不在允许白名单中（仅允许: {', '.join(sorted(ALLOWED_CUSTOM_BINS))}）"
            )

    if binary == "ip":
        args = tokens[1:]
        lower_args = [a.lower() for a in args]
        for a in lower_args:
            if a in FORBIDDEN_IP_TOKENS or a.startswith("-batch=") or a.startswith("--batch="):
                raise ValueError(f"第 {idx + 1} 条 ip 命令包含被禁止的高危参数 '{a}'")
        subcmd = None
        for a in args:
            if a.startswith("-"):
                continue
            subcmd = a.lower()
            break
        if subcmd not in ALLOWED_IP_SUBCMDS:
            raise ValueError(
                f"第 {idx + 1} 条 ip 命令子命令 '{subcmd or ''}' 不在允许范围内（仅允许: {', '.join(sorted(ALLOWED_IP_SUBCMDS))}）"
            )

    # 统一规范化为裸命令名（系统 PATH 执行），避免非标准绝对路径残留
    return [binary] + tokens[1:]


def validate_iface_name(name: str, field: str = "接口名") -> str:
    name = (name or "").strip()
    if not name or not IFACE_NAME_RE.match(name):
        raise ValueError(
            f"{field} '{name}' 不合法：必须为 1-15 位字母/数字/点/下划线/短横线，且以字母或数字开头。"
        )
    return name


def validate_vlan_id(val: Any, allow_none: bool = True) -> Optional[int]:
    if val is None or val == "":
        if allow_none:
            return None
        raise ValueError("VLAN ID 不能为空")
    try:
        vid = int(val)
    except (TypeError, ValueError):
        raise ValueError(f"VLAN ID '{val}' 必须为整数")
    if vid < 0 or vid > 4094:
        raise ValueError(f"VLAN ID {vid} 超出有效范围 (0-4094)")
    return vid


def validate_trunks(trunks: Any) -> List[int]:
    if not trunks:
        return []
    if isinstance(trunks, str):
        parts = [p.strip() for p in trunks.split(",") if p.strip()]
    elif isinstance(trunks, list):
        parts = trunks
    else:
        raise ValueError("Trunks 必须为 VLAN ID 列表或逗号分隔字符串")
    result = []
    for item in parts:
        vid = validate_vlan_id(item, allow_none=False)
        if vid is not None and vid not in result:
            result.append(vid)
    return sorted(result)


def validate_cidr(cidr: str) -> str:
    cidr = (cidr or "").strip()
    if not cidr:
        return ""
    try:
        iface = ipaddress.ip_interface(cidr)
        return str(iface)
    except ValueError as exc:
        raise ValueError(f"IP/掩码 '{cidr}' 格式无效（示例: 192.168.40.10/24）: {exc}")


def validate_mtu(mtu: Any) -> Optional[int]:
    if mtu is None or mtu == "":
        return None
    try:
        m = int(mtu)
    except (TypeError, ValueError):
        raise ValueError(f"MTU '{mtu}' 必须为整数")
    if m < 68 or m > 9216:
        raise ValueError(f"MTU {m} 超出有效范围 (68-9216)")
    return m


def validate_health_targets(targets: Any) -> List[str]:
    if not targets:
        return []
    if isinstance(targets, str):
        raw_list = [x.strip() for x in re.split(r"[\s,;]+", targets) if x.strip()]
    elif isinstance(targets, list):
        raw_list = [str(x).strip() for x in targets if str(x).strip()]
    else:
        raise ValueError("健康检测目标必须为 IP 列表")
    cleaned: List[str] = []
    for t in raw_list:
        if not TARGET_HOST_RE.match(t) or t.startswith("-"):
            raise ValueError(f"健康检测目标 '{t}' 格式不合法")
        if t not in cleaned:
            cleaned.append(t)
    return cleaned[:10]


def validate_config(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """深度校验并规范化完整配置字典。"""
    if not isinstance(cfg, dict):
        raise ValueError("配置必须是 JSON 对象")

    clean = default_config()
    clean["schema_version"] = 2
    clean["updated_at"] = datetime.datetime.now().isoformat(timespec="seconds")

    raw_settings = cfg.get("settings") or {}
    raw_hc = raw_settings.get("health_check") or {}
    hc_action = str(raw_hc.get("action", "rollback_last")).strip()
    if hc_action not in ("rollback_last", "reset_baseline", "reset_rule"):
        hc_action = "rollback_last"
    hc_targets = validate_health_targets(raw_hc.get("targets"))
    hc_enabled = bool(raw_hc.get("enabled", False))
    if hc_enabled and not hc_targets:
        raise ValueError("启用健康检测时，至少需要配置一个网关或检测 IP 地址。")

    exec_mode = str(raw_settings.get("exec_mode", "auto")).strip()
    if exec_mode not in ("auto", "spm_direct", "root_agent"):
        exec_mode = "auto"

    raw_wait_bridges = raw_settings.get("wait_bridges") or []
    if isinstance(raw_wait_bridges, str):
        wait_bridges_list = [x.strip() for x in re.split(r"[\s,;]+", raw_wait_bridges) if x.strip()]
    elif isinstance(raw_wait_bridges, list):
        wait_bridges_list = [str(b).strip() for b in raw_wait_bridges if str(b).strip()]
    else:
        raise ValueError("wait_bridges 必须为网桥名称列表或逗号分隔字符串")

    clean["settings"] = {
        "restore_on_boot": bool(raw_settings.get("restore_on_boot", True)),
        "wait_timeout_sec": max(5, min(300, int(raw_settings.get("wait_timeout_sec", 90)))),
        "wait_bridges": [validate_iface_name(b, "等待网桥") for b in wait_bridges_list],
        "stop_on_error": bool(raw_settings.get("stop_on_error", False)),
        "exec_mode": exec_mode,
        "health_check": {
            "enabled": hc_enabled,
            "targets": hc_targets,
            "require_all_fail": bool(raw_hc.get("require_all_fail", True)),
            "interval_sec": max(5, min(300, int(raw_hc.get("interval_sec", 15)))),
            "fail_threshold": max(2, min(60, int(raw_hc.get("fail_threshold", 4)))),
            "ping_timeout_sec": clamp_ping_timeout(raw_hc.get("ping_timeout_sec", 2)),
            "action": hc_action,
            "cooldown_sec": max(30, min(3600, int(raw_hc.get("cooldown_sec", 180)))),
        },
    }

    # 1. Bridges
    seen_br: Set[str] = set()
    for br in cfg.get("bridges") or []:
        name = validate_iface_name(br.get("name", ""), "网桥名")
        if name in seen_br:
            raise ValueError(f"存在重复网桥定义: {name}")
        seen_br.add(name)
        parent = (br.get("parent") or "").strip()
        vlan = validate_vlan_id(br.get("vlan"), allow_none=True)
        if parent:
            parent = validate_iface_name(parent, "父网桥")
            if vlan is None:
                raise ValueError(f"Fake Bridge '{name}' 指定了父网桥 '{parent}'，必须同时指定 VLAN ID")
        clean["bridges"].append(
            {
                "name": name,
                "parent": parent,
                "vlan": vlan,
                "fail_mode": br.get("fail_mode", "") if br.get("fail_mode", "") in ("", "standalone", "secure") else "",
                "stp_enable": bool(br.get("stp_enable", False)),
                "enabled": bool(br.get("enabled", True)),
                "comment": sanitize_single_line(br.get("comment", "")),
            }
        )

    # 2. NIC Bindings（物理网口归属 / 交换机拓展）
    seen_nics: Set[str] = set()
    for nb in cfg.get("nic_bindings") or []:
        nic = validate_iface_name(nb.get("nic", ""), "物理网口")
        if is_vm_protected_port(nic):
            raise ValueError(f"不允许将虚拟机保护端口 '{nic}' 加入物理网口绑定")
        if nic in seen_nics:
            raise ValueError(f"物理网口 '{nic}' 存在重复绑定配置")
        seen_nics.add(nic)
        target_br = validate_iface_name(nb.get("target_bridge", ""), "目标网桥")
        vlan_mode = (nb.get("vlan_mode") or "").strip()
        if vlan_mode not in VALID_VLAN_MODES:
            raise ValueError(f"物理网口 '{nic}' 的 vlan_mode '{vlan_mode}' 无效")
        clean["nic_bindings"].append(
            {
                "nic": nic,
                "target_bridge": target_br,
                "tag": validate_vlan_id(nb.get("tag"), allow_none=True),
                "trunks": validate_trunks(nb.get("trunks")),
                "vlan_mode": vlan_mode,
                "mtu": validate_mtu(nb.get("mtu")),
                "flush_nic_ip": bool(nb.get("flush_nic_ip", True)),
                "remove_old_empty_bridge": bool(nb.get("remove_old_empty_bridge", False)),
                "enabled": bool(nb.get("enabled", True)),
                "comment": sanitize_single_line(nb.get("comment", "")),
            }
        )

    # 3. Ports (internal VLAN / system)
    seen_ports: Set[str] = set()
    for p in cfg.get("ports") or []:
        bridge = validate_iface_name(p.get("bridge", ""), "所属网桥")
        name = validate_iface_name(p.get("name", ""), "端口名")
        if is_vm_protected_port(name):
            raise ValueError(f"不允许通过端口配置改动虚拟机接口 '{name}'")
        if name in seen_ports:
            raise ValueError(f"存在重复端口定义: {name}")
        seen_ports.add(name)
        ptype = (p.get("type") or "internal").strip()
        if ptype not in ("internal", "system"):
            raise ValueError(f"端口 '{name}' 类型 '{ptype}' 不支持（仅支持 internal 或 system）")
        vlan_mode = (p.get("vlan_mode") or "").strip()
        if vlan_mode not in VALID_VLAN_MODES:
            raise ValueError(f"端口 '{name}' 的 vlan_mode '{vlan_mode}' 无效")
        tag = validate_vlan_id(p.get("tag"), allow_none=True)
        trunks = validate_trunks(p.get("trunks"))
        ip_cidr = validate_cidr(p.get("ip_cidr", ""))
        gateway = (p.get("gateway") or "").strip()
        if gateway:
            try:
                ipaddress.ip_address(gateway)
            except ValueError:
                raise ValueError(f"网关地址 '{gateway}' 无效")
        mtu = validate_mtu(p.get("mtu"))
        clean["ports"].append(
            {
                "bridge": bridge,
                "name": name,
                "type": ptype,
                "tag": tag,
                "trunks": trunks,
                "vlan_mode": vlan_mode,
                "ip_cidr": ip_cidr,
                "gateway": gateway,
                "mtu": mtu,
                "link_up": bool(p.get("link_up", True)),
                "enabled": bool(p.get("enabled", True)),
                "comment": sanitize_single_line(p.get("comment", "")),
            }
        )

    # 4. Patch Links
    seen_patches = set()
    for pl in cfg.get("patch_links") or []:
        br_a = validate_iface_name(pl.get("bridge_a", ""), "网桥 A")
        port_a = validate_iface_name(pl.get("port_a", ""), "Patch 端口 A")
        br_b = validate_iface_name(pl.get("bridge_b", ""), "网桥 B")
        port_b = validate_iface_name(pl.get("port_b", ""), "Patch 端口 B")
        if port_a == port_b:
            raise ValueError("Patch 链路两端端口名不能相同")
        key = (port_a, port_b)
        if key in seen_patches:
            raise ValueError(f"重复的 Patch 链路: {port_a} <-> {port_b}")
        seen_patches.add(key)
        clean["patch_links"].append(
            {
                "bridge_a": br_a,
                "port_a": port_a,
                "bridge_b": br_b,
                "port_b": port_b,
                "tag_a": validate_vlan_id(pl.get("tag_a"), allow_none=True),
                "tag_b": validate_vlan_id(pl.get("tag_b"), allow_none=True),
                "enabled": bool(pl.get("enabled", True)),
                "comment": sanitize_single_line(pl.get("comment", "")),
            }
        )

    # 5. Custom Commands
    for idx, cmd_item in enumerate(cfg.get("custom_commands") or []):
        raw_cmd = sanitize_single_line(cmd_item.get("command", ""), max_len=1024)
        if not raw_cmd:
            continue
        try:
            tokens = shlex.split(raw_cmd)
        except ValueError as exc:
            raise ValueError(f"第 {idx + 1} 条自定义命令语法错误: {exc}")
        if not tokens:
            continue
        safe_tokens = resolve_trusted_custom_cmd(tokens, idx)
        clean["custom_commands"].append(
            {
                "id": sanitize_single_line(cmd_item.get("id") or f"cmd_{idx + 1}", max_len=64),
                "command": " ".join(shlex.quote(tok) for tok in safe_tokens),
                "enabled": bool(cmd_item.get("enabled", True)),
                "comment": sanitize_single_line(cmd_item.get("comment", "")),
            }
        )

    return clean


def generate_plan(cfg: Dict[str, Any]) -> List[Dict[str, Any]]:
    """将持久化配置编译为有序、幂等的命令执行计划列表。"""
    clean = validate_config(cfg)
    plan: List[Dict[str, Any]] = []

    def add_step(step: str, argv: List[str]) -> None:
        plan.append(
            {
                "step": step,
                "argv": argv,
                "display": " ".join(shlex.quote(a) for a in argv),
            }
        )

    # 1. Custom Bridges (must exist before attaching NICs / ports)
    for br in clean["bridges"]:
        if not br["enabled"]:
            continue
        if br["parent"] and br["vlan"] is not None:
            add_step(
                f"创建 Fake Bridge {br['name']} (父网桥 {br['parent']}, VLAN {br['vlan']})",
                ["ovs-vsctl", "--may-exist", "add-br", br["name"], br["parent"], str(br["vlan"])],
            )
        else:
            add_step(
                f"创建网桥 {br['name']}",
                ["ovs-vsctl", "--may-exist", "add-br", br["name"]],
            )
        if br["fail_mode"]:
            add_step(
                f"设置网桥 {br['name']} fail_mode={br['fail_mode']}",
                ["ovs-vsctl", "set-fail-mode", br["name"], br["fail_mode"]],
            )
        add_step(
            f"{'启用' if br['stp_enable'] else '关闭'}网桥 {br['name']} STP",
            ["ovs-vsctl", "set", "Bridge", br["name"], f"stp_enable={'true' if br['stp_enable'] else 'false'}"],
        )

    # 2. Physical NIC Bindings（空闲网口变交换机 / 跨网桥迁移）
    for nb in clean["nic_bindings"]:
        if not nb["enabled"]:
            continue
        nic = nb["nic"]
        target_br = nb["target_bridge"]
        # 原子事务：先从旧网桥解绑（如存在），再加入目标网桥
        argv = [
            "ovs-vsctl",
            "--if-exists",
            "del-port",
            nic,
            "--",
            "--may-exist",
            "add-port",
            target_br,
            nic,
        ]
        if nb["tag"] is not None:
            argv.append(f"tag={nb['tag']}")
        if nb["trunks"]:
            argv.append(f"trunks={','.join(str(t) for t in nb['trunks'])}")
        if nb["vlan_mode"]:
            argv.append(f"vlan_mode={nb['vlan_mode']}")
        add_step(f"将物理网口 {nic} 接入交换网桥 {target_br}", argv)

        if nb["flush_nic_ip"]:
            add_step(
                f"清理物理网口 {nic} 上的残留三层 IP（由网桥统一承载）",
                ["ip", "addr", "flush", "dev", nic],
            )
        if nb["mtu"]:
            add_step(
                f"设置物理网口 {nic} MTU={nb['mtu']}",
                ["ip", "link", "set", "dev", nic, "mtu", str(nb["mtu"])],
            )
        add_step(
            f"启用物理网口 {nic} 链路",
            ["ip", "link", "set", "dev", nic, "up"],
        )

    # 3. Ports & Internal VLAN Interfaces
    for p in clean["ports"]:
        if not p["enabled"]:
            continue
        argv = ["ovs-vsctl", "--may-exist", "add-port", p["bridge"], p["name"]]
        if p["tag"] is not None:
            argv.append(f"tag={p['tag']}")
        if p["trunks"]:
            argv.append(f"trunks={','.join(str(t) for t in p['trunks'])}")
        if p["vlan_mode"]:
            argv.append(f"vlan_mode={p['vlan_mode']}")
        if p["type"] == "internal":
            argv.extend(["--", "set", "Interface", p["name"], "type=internal"])
        add_step(f"配置端口 {p['name']} -> {p['bridge']} ({p['type']})", argv)

        port_set_props = []
        port_clear_cols = []
        if p["tag"] is not None:
            port_set_props.append(f"tag={p['tag']}")
        else:
            port_clear_cols.append("tag")
        if p["trunks"]:
            port_set_props.append(f"trunks={','.join(str(t) for t in p['trunks'])}")
        else:
            port_clear_cols.append("trunks")
        if p["vlan_mode"]:
            port_set_props.append(f"vlan_mode={p['vlan_mode']}")
        else:
            port_clear_cols.append("vlan_mode")

        sync_argv: List[str] = ["ovs-vsctl"]
        if port_set_props:
            sync_argv.extend(["set", "Port", p["name"], *port_set_props])
        for col in port_clear_cols:
            if len(sync_argv) > 1:
                sync_argv.append("--")
            sync_argv.extend(["clear", "Port", p["name"], col])
        if len(sync_argv) > 1:
            add_step(f"同步端口 {p['name']} VLAN 属性", sync_argv)

        if p["mtu"]:
            add_step(
                f"设置接口 {p['name']} MTU={p['mtu']}",
                ["ip", "link", "set", "dev", p["name"], "mtu", str(p["mtu"])],
            )
        if p["ip_cidr"]:
            add_step(
                f"配置接口 {p['name']} IP {p['ip_cidr']}",
                ["ip", "addr", "replace", p["ip_cidr"], "dev", p["name"]],
            )
        if p["link_up"]:
            add_step(
                f"启用接口 {p['name']}",
                ["ip", "link", "set", "dev", p["name"], "up"],
            )
        if p["gateway"]:
            add_step(
                f"添加通过 {p['name']} 的网关路由 {p['gateway']}",
                ["ip", "route", "replace", "default", "via", p["gateway"], "dev", p["name"]],
            )

    # 4. Patch Links
    for pl in clean["patch_links"]:
        if not pl["enabled"]:
            continue
        argv_a = ["ovs-vsctl", "--may-exist", "add-port", pl["bridge_a"], pl["port_a"]]
        if pl["tag_a"] is not None:
            argv_a.append(f"tag={pl['tag_a']}")
        argv_a.extend(
            [
                "--",
                "set",
                "Interface",
                pl["port_a"],
                "type=patch",
                f"options:peer={pl['port_b']}",
            ]
        )
        add_step(f"创建 Patch 端 A: {pl['port_a']} ({pl['bridge_a']})", argv_a)

        argv_b = ["ovs-vsctl", "--may-exist", "add-port", pl["bridge_b"], pl["port_b"]]
        if pl["tag_b"] is not None:
            argv_b.append(f"tag={pl['tag_b']}")
        argv_b.extend(
            [
                "--",
                "set",
                "Interface",
                pl["port_b"],
                "type=patch",
                f"options:peer={pl['port_a']}",
            ]
        )
        add_step(f"创建 Patch 端 B: {pl['port_b']} ({pl['bridge_b']})", argv_b)

    # 5. Custom Commands
    for item in clean["custom_commands"]:
        if not item["enabled"]:
            continue
        tokens = shlex.split(item["command"])
        add_step(f"自定义命令: {item['comment'] or item['id']}", tokens)

    return plan


def export_shell_script(cfg: Dict[str, Any]) -> str:
    """导出为可直接运行的独立 Bash 脚本（便于迁移或应急备份）。"""
    plan = generate_plan(cfg)
    lines = [
        "#!/bin/bash",
        "# 由 Synology DSM 7 OVS Manager 自动生成",
        f"# 生成时间: {datetime.datetime.now().isoformat(timespec='seconds')}",
        "set -e",
        "",
        "for i in $(seq 1 45); do",
        "    if ovs-vsctl show >/dev/null 2>&1; then break; fi",
        "    sleep 2",
        "done",
        "",
    ]
    for item in plan:
        safe_step = sanitize_single_line(item.get("step", ""), max_len=300)
        lines.append(f"# {safe_step}")
        lines.append(item["display"])
        lines.append("")
    return "\n".join(lines)


class OVSConfigStore:
    """管理持久化配置、首次运行基准快照（baseline.json）、上一次良好配置及历史备份。"""

    MAX_LOG_BYTES = 1024 * 1024  # 1 MiB 自动轮转阈值
    TAIL_READ_BYTES = 256 * 1024  # 尾部读取最大字节数

    def __init__(self, config_path: str = DEFAULT_CONFIG_PATH, log_path: str = DEFAULT_LOG_PATH):
        self.config_path = Path(config_path)
        self.log_path = Path(log_path)
        self.backup_dir = self.config_path.parent / "backups"
        self.baseline_path = self.config_path.parent / "baseline.json"
        self.last_good_path = self.config_path.parent / "last-good-config.json"

    @staticmethod
    def _fix_shared_perms(path: Path, is_dir: bool = False) -> None:
        """在 root 身份写入文件/目录后保持 ovs_manager 与 http 均可读写，避免 CGI 与 Root 进程权限冲突。"""
        if os.geteuid() != 0:
            return
        uid = -1
        gid = -1
        try:
            uid = pwd.getpwnam("ovs_manager").pw_uid
        except KeyError:
            pass
        try:
            gid = grp.getgrnam("http").gr_gid
        except KeyError:
            pass
        if uid != -1 or gid != -1:
            try:
                os.chown(path, uid, gid)
            except OSError:
                pass
        try:
            os.chmod(path, 0o2775 if is_dir else 0o664)
        except OSError:
            pass

    def ensure_dirs(self) -> None:
        for d in (self.config_path.parent, self.backup_dir, self.log_path.parent):
            d.mkdir(parents=True, exist_ok=True)
            self._fix_shared_perms(d, is_dir=True)

    def load(self) -> Dict[str, Any]:
        if not self.config_path.exists():
            return default_config()
        try:
            with self.config_path.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, dict):
                raise ValueError("配置文件根节点不是 JSON 对象")
            # 向后兼容 v1 配置，补齐新字段
            base = default_config()
            base.update(data)
            base["settings"] = {**default_config()["settings"], **(data.get("settings") or {})}
            base["settings"]["health_check"] = {
                **default_health_check(),
                **(base["settings"].get("health_check") or {}),
            }
            base.setdefault("nic_bindings", [])
            return base
        except Exception as exc:
            # 保留损坏副本并记录告警，防止后续保存时静默丢失原配置
            try:
                self.ensure_dirs()
                ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
                corrupt_copy = self.backup_dir / f"ovs-config_corrupt_{ts}.json"
                shutil.copy2(self.config_path, corrupt_copy)
                self._fix_shared_perms(corrupt_copy, is_dir=False)
                self.append_log(f"[WARN] 配置文件解析失败 ({exc})，已备份损坏文件至 {corrupt_copy.name} 并回退默认配置")
            except Exception:
                pass
            return default_config()

    def _atomic_write_json(self, target: Path, payload: Dict[str, Any]) -> None:
        self.ensure_dirs()
        tmp_path = target.parent / f".{target.name}.{os.getpid()}.{time.time_ns()}.tmp"
        with tmp_path.open("w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        self._fix_shared_perms(tmp_path, is_dir=False)
        os.replace(tmp_path, target)
        self._fix_shared_perms(target, is_dir=False)

    def save(self, cfg: Dict[str, Any]) -> Dict[str, Any]:
        clean = validate_config(cfg)
        self.ensure_dirs()
        if self.config_path.exists():
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
            backup_file = self.backup_dir / f"ovs-config_{ts}.json"
            shutil.copy2(self.config_path, backup_file)
            self._fix_shared_perms(backup_file, is_dir=False)
            backups = sorted(self.backup_dir.glob("ovs-config_*.json"))
            # 仅清理正常备份，保留 corrupt 备份便于排查
            normal_backups = [b for b in backups if "_corrupt_" not in b.name]
            for old in normal_backups[:-20]:
                try:
                    old.unlink()
                except OSError:
                    pass
        self._atomic_write_json(self.config_path, clean)
        return clean

    def save_last_good(self, cfg: Dict[str, Any]) -> None:
        self._atomic_write_json(self.last_good_path, cfg)

    def load_last_good(self) -> Optional[Dict[str, Any]]:
        if not self.last_good_path.exists():
            return None
        try:
            with self.last_good_path.open("r", encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            return None

    def save_baseline(self, baseline: Dict[str, Any]) -> Dict[str, Any]:
        self._atomic_write_json(self.baseline_path, baseline)
        return baseline

    def load_baseline(self) -> Optional[Dict[str, Any]]:
        if not self.baseline_path.exists():
            return None
        try:
            with self.baseline_path.open("r", encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            return None

    def append_log(self, message: str) -> None:
        self.ensure_dirs()
        try:
            if self.log_path.exists() and self.log_path.stat().st_size >= self.MAX_LOG_BYTES:
                rotated = self.log_path.with_suffix(self.log_path.suffix + ".1")
                os.replace(self.log_path, rotated)
                self._fix_shared_perms(rotated, is_dir=False)
        except OSError:
            pass
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        safe_msg = sanitize_single_line(message, max_len=2000)
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(f"[{ts}] {safe_msg}\n")
        self._fix_shared_perms(self.log_path, is_dir=False)

    def read_logs(self, max_lines: int = 200) -> str:
        max_lines = clamp_max_lines(max_lines)
        if not self.log_path.exists():
            return "暂无恢复或执行日志。"
        size = self.log_path.stat().st_size
        with self.log_path.open("rb") as fh:
            if size > self.TAIL_READ_BYTES:
                fh.seek(size - self.TAIL_READ_BYTES)
                # 丢弃可能截断的首行残片
                fh.readline()
            data = fh.read().decode("utf-8", errors="replace")
        lines = data.splitlines(keepends=True)
        return "".join(lines[-max_lines:])


class OVSExecutor:
    """实际执行 ovs-vsctl / ip / ping 命令的底层封装（支持 Mock 模式）。"""

    def __init__(self, mock: bool = False):
        self.mock = mock
        self._mock_state = self._init_mock_state() if mock else None
        self._mock_ping_override: Optional[Dict[str, bool]] = None

    def _init_mock_state(self) -> Dict[str, Any]:
        return {
            "ovs_version": "2.15.9 (Synology Mock)",
            "bridges": {
                "ovs_eth0": {
                    "name": "ovs_eth0",
                    "syno_managed": True,
                    "fail_mode": "standalone",
                    "stp_enable": False,
                    "ports": {
                        "eth0": {"name": "eth0", "type": "system", "tag": None, "trunks": [], "vlan_mode": "", "peer": ""},
                        "ovs_eth0": {"name": "ovs_eth0", "type": "internal", "tag": None, "trunks": [], "vlan_mode": "", "peer": ""},
                        "tap100i0": {"name": "tap100i0", "type": "system", "tag": None, "trunks": [], "vlan_mode": "", "peer": ""},
                    },
                },
                "ovs_eth1": {
                    "name": "ovs_eth1",
                    "syno_managed": True,
                    "fail_mode": "standalone",
                    "stp_enable": False,
                    "ports": {
                        "eth1": {"name": "eth1", "type": "system", "tag": None, "trunks": [], "vlan_mode": "", "peer": ""},
                        "ovs_eth1": {"name": "ovs_eth1", "type": "internal", "tag": None, "trunks": [], "vlan_mode": "", "peer": ""},
                    },
                },
                "ovs_eth2": {
                    "name": "ovs_eth2",
                    "syno_managed": True,
                    "fail_mode": "standalone",
                    "stp_enable": False,
                    "ports": {
                        "eth2": {"name": "eth2", "type": "system", "tag": None, "trunks": [], "vlan_mode": "", "peer": ""},
                        "ovs_eth2": {"name": "ovs_eth2", "type": "internal", "tag": None, "trunks": [], "vlan_mode": "", "peer": ""},
                    },
                },
            },
            "ip_info": {
                "ovs_eth0": {"state": "UP", "mtu": 1500, "mac": "00:11:32:aa:bb:01", "ips": ["192.168.1.10/24"], "master": ""},
                "ovs_eth1": {"state": "DOWN", "mtu": 1500, "mac": "00:11:32:aa:bb:02", "ips": [], "master": ""},
                "ovs_eth2": {"state": "DOWN", "mtu": 1500, "mac": "00:11:32:aa:bb:03", "ips": [], "master": ""},
                "eth0": {"state": "UP", "mtu": 1500, "mac": "00:11:32:aa:bb:01", "ips": [], "master": "ovs-system"},
                "eth1": {"state": "UP", "mtu": 1500, "mac": "00:11:32:aa:bb:02", "ips": [], "master": "ovs-system"},
                "eth2": {"state": "DOWN", "mtu": 1500, "mac": "00:11:32:aa:bb:03", "ips": [], "master": "ovs-system"},
                "tap100i0": {"state": "UP", "mtu": 1500, "mac": "fe:54:00:12:34:56", "ips": [], "master": "ovs-system"},
            },
        }

    def run_cmd(self, argv: List[str], timeout: int = 15) -> Tuple[int, str, str]:
        if self.mock:
            return self._run_mock_cmd(argv)
        try:
            proc = subprocess.run(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
                check=False,
            )
            return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
        except FileNotFoundError:
            return 127, "", f"命令不存在: {argv[0]}"
        except subprocess.TimeoutExpired:
            return 124, "", f"命令执行超时 ({timeout}s): {' '.join(argv)}"
        except Exception as exc:
            return 1, "", str(exc)

    def _run_mock_ovs_subcmd(self, raw_args: List[str]) -> Tuple[int, str, str]:
        assert self._mock_state is not None
        args = [a for a in raw_args if a not in ("--may-exist", "--if-exists")]
        if not args:
            return 0, "", ""
        if args[0] == "add-br" and len(args) >= 2:
            br = args[1]
            self._mock_state["bridges"].setdefault(
                br,
                {
                    "name": br,
                    "syno_managed": bool(SYNO_MANAGED_BRIDGE_RE.match(br)),
                    "fail_mode": "standalone",
                    "stp_enable": False,
                    "ports": {br: {"name": br, "type": "internal", "tag": None, "trunks": [], "vlan_mode": "", "peer": ""}},
                },
            )
            self._mock_state["ip_info"].setdefault(br, {"state": "DOWN", "mtu": 1500, "mac": "fe:54:00:00:00:01", "ips": [], "master": ""})
            return 0, "", ""
        if args[0] == "del-br" and len(args) >= 2:
            self._mock_state["bridges"].pop(args[1], None)
            return 0, "", ""
        if args[0] == "del-port" and len(args) >= 2:
            target = args[-1]
            for br_obj in self._mock_state["bridges"].values():
                br_obj["ports"].pop(target, None)
            return 0, "", ""
        if args[0] == "add-port" and len(args) >= 3:
            br, port = args[1], args[2]
            if br not in self._mock_state["bridges"]:
                return 1, "", f"ovs-vsctl: no bridge named {br}"
            ptype = "system"
            tag = None
            trunks: List[int] = []
            vlan_mode = ""
            peer = ""
            for tok in args[3:]:
                if tok.startswith("tag="):
                    tag = int(tok.split("=", 1)[1])
                elif tok.startswith("trunks="):
                    trunks = [int(x) for x in tok.split("=", 1)[1].split(",") if x]
                elif tok.startswith("vlan_mode="):
                    vlan_mode = tok.split("=", 1)[1]
                elif tok.startswith("type="):
                    ptype = tok.split("=", 1)[1]
                elif tok.startswith("options:peer="):
                    peer = tok.split("=", 1)[1]
            self._mock_state["bridges"][br]["ports"][port] = {
                "name": port,
                "type": ptype,
                "tag": tag,
                "trunks": trunks,
                "vlan_mode": vlan_mode,
                "peer": peer,
            }
            self._mock_state["ip_info"].setdefault(port, {"state": "DOWN", "mtu": 1500, "mac": "fe:54:00:aa:00:01", "ips": [], "master": ""})
            return 0, "", ""
        if args[0] == "set" and len(args) >= 4 and args[1] == "Interface":
            target = args[2]
            for br_obj in self._mock_state["bridges"].values():
                if target in br_obj["ports"]:
                    for tok in args[3:]:
                        if tok.startswith("type="):
                            br_obj["ports"][target]["type"] = tok.split("=", 1)[1]
                        elif tok.startswith("options:peer="):
                            br_obj["ports"][target]["peer"] = tok.split("=", 1)[1]
            return 0, "", ""
        if args[0] == "set" and len(args) >= 4 and args[1] == "Bridge":
            br = args[2]
            if br in self._mock_state["bridges"]:
                for tok in args[3:]:
                    if tok.startswith("stp_enable="):
                        self._mock_state["bridges"][br]["stp_enable"] = tok.split("=", 1)[1].lower() == "true"
            return 0, "", ""
        if args[0] == "set-fail-mode" and len(args) >= 3:
            br = args[1]
            if br in self._mock_state["bridges"]:
                self._mock_state["bridges"][br]["fail_mode"] = args[2]
            return 0, "", ""
        if args[0] == "set" and len(args) >= 4 and args[1] == "Port":
            target = args[2]
            for br_obj in self._mock_state["bridges"].values():
                if target in br_obj["ports"]:
                    for tok in args[3:]:
                        if tok.startswith("tag="):
                            br_obj["ports"][target]["tag"] = int(tok.split("=", 1)[1])
                        elif tok.startswith("trunks="):
                            br_obj["ports"][target]["trunks"] = [int(x) for x in tok.split("=", 1)[1].split(",") if x]
                        elif tok.startswith("vlan_mode="):
                            br_obj["ports"][target]["vlan_mode"] = tok.split("=", 1)[1]
            return 0, "", ""
        if args[0] == "clear" and len(args) >= 4 and args[1] == "Port":
            target, col = args[2], args[3]
            for br_obj in self._mock_state["bridges"].values():
                if target in br_obj["ports"]:
                    if col == "tag":
                        br_obj["ports"][target]["tag"] = None
                    elif col == "trunks":
                        br_obj["ports"][target]["trunks"] = []
                    elif col == "vlan_mode":
                        br_obj["ports"][target]["vlan_mode"] = ""
            return 0, "", ""
        return 0, "", ""

    def _run_mock_cmd(self, argv: List[str]) -> Tuple[int, str, str]:
        assert self._mock_state is not None
        cmd = argv[0]
        if cmd == "ovs-vsctl":
            # 支持 `--` 分隔的多条原子子命令
            subcmds: List[List[str]] = []
            cur: List[str] = []
            for tok in argv[1:]:
                if tok == "--":
                    if cur:
                        subcmds.append(cur)
                        cur = []
                else:
                    cur.append(tok)
            if cur:
                subcmds.append(cur)
            for sc in subcmds:
                rc, out, err = self._run_mock_ovs_subcmd(sc)
                if rc != 0:
                    return rc, out, err
            return 0, "", ""
        if cmd == "ip":
            if len(argv) >= 5 and argv[1] == "addr" and argv[2] in ("add", "replace"):
                cidr, dev = argv[3], argv[5] if len(argv) > 5 else argv[4]
                info = self._mock_state["ip_info"].setdefault(dev, {"state": "DOWN", "mtu": 1500, "mac": "fe:54:00:aa:00:01", "ips": [], "master": ""})
                if cidr not in info["ips"]:
                    info["ips"].append(cidr)
                return 0, "", ""
            if len(argv) >= 5 and argv[1] == "addr" and argv[2] == "flush":
                dev = argv[4]
                if dev in self._mock_state["ip_info"]:
                    self._mock_state["ip_info"][dev]["ips"] = []
                return 0, "", ""
            if len(argv) >= 5 and argv[1] == "link" and argv[2] == "set":
                dev = argv[4] if argv[3] == "dev" else argv[3]
                info = self._mock_state["ip_info"].setdefault(dev, {"state": "DOWN", "mtu": 1500, "mac": "fe:54:00:aa:00:01", "ips": [], "master": ""})
                if "up" in argv:
                    info["state"] = "UP"
                if "down" in argv:
                    info["state"] = "DOWN"
                if "mtu" in argv:
                    idx = argv.index("mtu")
                    if idx + 1 < len(argv):
                        info["mtu"] = int(argv[idx + 1])
                return 0, "", ""
            return 0, "", ""
        return 0, "", ""

    def is_ovs_ready(self) -> bool:
        if self.mock:
            return True
        rc, _, _ = self.run_cmd(["ovs-vsctl", "--timeout=3", "show"], timeout=5)
        return rc == 0

    def _collect_ip_info(self) -> Dict[str, Dict[str, Any]]:
        if self.mock:
            assert self._mock_state is not None
            return copy.deepcopy(self._mock_state["ip_info"])
        info: Dict[str, Dict[str, Any]] = {}
        rc, out, _ = self.run_cmd(["ip", "-j", "addr", "show"], timeout=8)
        if rc == 0 and out:
            try:
                data = json.loads(out)
                for item in data:
                    name = item.get("ifname", "")
                    ips = []
                    for addr in item.get("addr_info") or []:
                        if addr.get("family") in ("inet", "inet6") and addr.get("local"):
                            ips.append(f"{addr['local']}/{addr.get('prefixlen', '')}")
                    operstate = item.get("operstate", "UNKNOWN")
                    flags = item.get("flags") or []
                    # Linux OVS internal 接口（如 ovs_eth0 / vlan*）常返回 operstate=UNKNOWN 但 flags 含 UP
                    effective_state = "UP" if (operstate == "UP" or (operstate == "UNKNOWN" and "UP" in flags)) else operstate
                    info[name] = {
                        "state": effective_state,
                        "mtu": item.get("mtu", 1500),
                        "mac": item.get("address", ""),
                        "ips": ips,
                        "master": item.get("master", ""),
                    }
                return info
            except Exception:
                pass
        rc, out, _ = self.run_cmd(["ip", "-o", "addr", "show"], timeout=8)
        if rc == 0:
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    dev = parts[1].rstrip(":")
                    entry = info.setdefault(dev, {"state": "UNKNOWN", "mtu": 1500, "mac": "", "ips": [], "master": ""})
                    if parts[2] in ("inet", "inet6"):
                        entry["ips"].append(parts[3])
        return info

    def _ovs_table_json(self, table: str, columns: List[str]) -> List[Dict[str, Any]]:
        rc, out, _ = self.run_cmd(
            ["ovs-vsctl", "--format=json", f"--columns={','.join(columns)}", "list", table],
            timeout=10,
        )
        if rc != 0 or not out:
            return []
        try:
            parsed = json.loads(out)
            headings = parsed.get("headings", [])
            return [dict(zip(headings, row)) for row in parsed.get("data", [])]
        except Exception:
            return []

    @staticmethod
    def _unpack_ovs_val(val: Any) -> Any:
        if isinstance(val, list) and len(val) == 2:
            kind, payload = val
            if kind == "set":
                return None if not payload else [OVSExecutor._unpack_ovs_val(x) for x in payload]
            if kind == "map":
                return {k: v for k, v in payload}
            if kind == "uuid":
                return payload
        return val

    def _build_physical_nics(self, bridges: List[Dict[str, Any]], ip_info: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
        port_to_bridge: Dict[str, Tuple[str, Dict[str, Any]]] = {}
        for br in bridges:
            for p in br.get("ports", []):
                port_to_bridge[p["name"]] = (br["name"], p)

        nic_names: Set[str] = set()
        for dev in ip_info.keys():
            if PHYS_NIC_RE.match(dev):
                nic_names.add(dev)
        for pname in port_to_bridge.keys():
            if PHYS_NIC_RE.match(pname):
                nic_names.add(pname)

        nics_out = []
        for nic in sorted(nic_names):
            net = ip_info.get(nic, {"state": "UNKNOWN", "mtu": 1500, "mac": "", "ips": [], "master": ""})
            cur_br, p_info = port_to_bridge.get(nic, ("", {}))
            master = net.get("master", "")
            is_bond_slave = bool(master and master.startswith("bond"))
            nics_out.append(
                {
                    "name": nic,
                    "current_bridge": cur_br,
                    "default_bridge": f"ovs_{nic}",
                    "state": net.get("state", "UNKNOWN"),
                    "mtu": net.get("mtu", 1500),
                    "mac": net.get("mac", ""),
                    "ips": net.get("ips", []),
                    "is_bond_slave": is_bond_slave,
                    "bond_master": master if is_bond_slave else "",
                    "tag": p_info.get("tag"),
                    "trunks": p_info.get("trunks") or [],
                    "vlan_mode": p_info.get("vlan_mode", ""),
                }
            )
        return nics_out

    def collect_live_topology(self) -> Dict[str, Any]:
        """采集当前系统完整的 OVS 拓扑结构及物理网口清单。"""
        ip_info = self._collect_ip_info()

        if self.mock:
            assert self._mock_state is not None
            bridges_out = []
            for br_name, br in self._mock_state["bridges"].items():
                ports_out = []
                for p in br["ports"].values():
                    net = ip_info.get(p["name"], {"state": "UNKNOWN", "mtu": 1500, "mac": "", "ips": []})
                    ports_out.append({**p, **net, "vm_protected": is_vm_protected_port(p["name"])})
                ports_out.sort(key=lambda x: x["name"])
                bridges_out.append(
                    {
                        "name": br_name,
                        "syno_managed": br["syno_managed"],
                        "fail_mode": br["fail_mode"],
                        "stp_enable": br["stp_enable"],
                        "ports": ports_out,
                    }
                )
            bridges_out.sort(key=lambda x: x["name"])
            return {
                "ovs_ready": True,
                "mock_mode": True,
                "ovs_version": self._mock_state["ovs_version"],
                "bridges": bridges_out,
                "physical_nics": self._build_physical_nics(bridges_out, ip_info),
                "raw_show": self._render_mock_show(),
            }

        if not self.is_ovs_ready():
            return {
                "ovs_ready": False,
                "mock_mode": False,
                "ovs_version": "",
                "bridges": [],
                "physical_nics": self._build_physical_nics([], ip_info),
                "raw_show": "",
                "error": "未检测到正在运行的 Open vSwitch 服务，请先在 DSM 控制面板 -> 网络 -> 网络界面 -> 管理 -> Open vSwitch 中启用 OVS。",
            }

        _, ver_out, _ = self.run_cmd(["ovs-vsctl", "--version"], timeout=5)
        ovs_version = ver_out.splitlines()[0] if ver_out else "Open vSwitch"
        _, raw_show, _ = self.run_cmd(["ovs-vsctl", "show"], timeout=8)

        iface_rows = self._ovs_table_json("Interface", ["_uuid", "name", "type", "options", "mac_in_use"])
        iface_by_uuid: Dict[str, Dict[str, Any]] = {}
        for r in iface_rows:
            uid = self._unpack_ovs_val(r.get("_uuid"))
            opts = self._unpack_ovs_val(r.get("options")) or {}
            iface_by_uuid[uid] = {
                "name": r.get("name", ""),
                "type": r.get("type", "") or "system",
                "peer": opts.get("peer", "") if isinstance(opts, dict) else "",
                "mac_in_use": self._unpack_ovs_val(r.get("mac_in_use")) or "",
            }

        port_rows = self._ovs_table_json("Port", ["_uuid", "name", "tag", "trunks", "vlan_mode", "interfaces"])
        port_by_uuid: Dict[str, Dict[str, Any]] = {}
        for r in port_rows:
            uid = self._unpack_ovs_val(r.get("_uuid"))
            ifaces = self._unpack_ovs_val(r.get("interfaces"))
            iface_uids = [ifaces] if isinstance(ifaces, str) else (ifaces if isinstance(ifaces, list) else [])
            primary_iface = iface_by_uuid.get(iface_uids[0], {}) if iface_uids else {}
            tag = self._unpack_ovs_val(r.get("tag"))
            trunks = self._unpack_ovs_val(r.get("trunks")) or []
            if isinstance(trunks, int):
                trunks = [trunks]
            vlan_mode = self._unpack_ovs_val(r.get("vlan_mode")) or ""
            pname = r.get("name", "")
            net = ip_info.get(pname, {"state": "UNKNOWN", "mtu": 1500, "mac": primary_iface.get("mac_in_use", ""), "ips": []})
            port_by_uuid[uid] = {
                "name": pname,
                "type": primary_iface.get("type", "system"),
                "tag": tag if isinstance(tag, int) else None,
                "trunks": trunks if isinstance(trunks, list) else [],
                "vlan_mode": vlan_mode if isinstance(vlan_mode, str) else "",
                "peer": primary_iface.get("peer", ""),
                "state": net["state"],
                "mtu": net["mtu"],
                "mac": net["mac"] or primary_iface.get("mac_in_use", ""),
                "ips": net["ips"],
                "vm_protected": is_vm_protected_port(pname),
            }

        br_rows = self._ovs_table_json("Bridge", ["name", "ports", "fail_mode", "stp_enable"])
        bridges_out = []
        for r in br_rows:
            br_name = r.get("name", "")
            p_uuids = self._unpack_ovs_val(r.get("ports"))
            p_list = [p_uuids] if isinstance(p_uuids, str) else (p_uuids if isinstance(p_uuids, list) else [])
            ports_out = [port_by_uuid[u] for u in p_list if u in port_by_uuid]
            ports_out.sort(key=lambda x: x["name"])
            bridges_out.append(
                {
                    "name": br_name,
                    "syno_managed": bool(SYNO_MANAGED_BRIDGE_RE.match(br_name)),
                    "fail_mode": self._unpack_ovs_val(r.get("fail_mode")) or "",
                    "stp_enable": bool(r.get("stp_enable", False)),
                    "ports": ports_out,
                }
            )
        bridges_out.sort(key=lambda x: x["name"])

        return {
            "ovs_ready": True,
            "mock_mode": False,
            "ovs_version": ovs_version,
            "bridges": bridges_out,
            "physical_nics": self._build_physical_nics(bridges_out, ip_info),
            "raw_show": raw_show,
        }

    def _render_mock_show(self) -> str:
        assert self._mock_state is not None
        lines = ["mock-ovs-uuid-0001"]
        for br_name, br in self._mock_state["bridges"].items():
            lines.append(f'    Bridge "{br_name}"')
            for p in br["ports"].values():
                lines.append(f'        Port "{p["name"]}"')
                if p["tag"] is not None:
                    lines.append(f"            tag: {p['tag']}")
                if p["trunks"]:
                    lines.append(f"            trunks: {p['trunks']}")
                lines.append(f'            Interface "{p["name"]}"')
                if p["type"] != "system":
                    lines.append(f"                type: {p['type']}")
                if p["peer"]:
                    lines.append(f'                options: {{peer="{p["peer"]}"}}')
        lines.append(f'    ovs_version: "{self._mock_state["ovs_version"]}"')
        return "\n".join(lines)

    def apply_config(
        self,
        cfg: Dict[str, Any],
        store: Optional[OVSConfigStore] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """执行（或 Dry-Run 预览）持久化配置，并在实际应用前自动备份 last-good-config.json。"""
        plan = generate_plan(cfg)
        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "steps_total": len(plan),
                "results": [{"step": s["step"], "command": s["display"], "rc": 0, "stdout": "", "stderr": ""} for s in plan],
            }

        stop_on_error = bool((cfg.get("settings") or {}).get("stop_on_error", False))
        results = []
        all_ok = True
        if store:
            store.append_log(f"=== 开始应用 OVS 持久化配置（共 {len(plan)} 步） ===")

        for item in plan:
            rc, out, err = self.run_cmd(item["argv"])
            ok = rc == 0
            if not ok:
                all_ok = False
            results.append(
                {
                    "step": item["step"],
                    "command": item["display"],
                    "rc": rc,
                    "stdout": out,
                    "stderr": err,
                }
            )
            if store:
                status = "OK" if ok else f"FAIL(rc={rc})"
                store.append_log(f"[{status}] {item['display']}" + (f" | err={err}" if err else ""))
            if not ok and stop_on_error:
                break

        # 若物理网口绑定要求清理原空网桥，安全检查无残留端口（尤其无 tap*/vnet*）后再删
        for nb in (cfg.get("nic_bindings") or []):
            if nb.get("enabled") and nb.get("remove_old_empty_bridge"):
                old_br = f"ovs_{nb['nic']}"
                if old_br != nb.get("target_bridge"):
                    topo = self.collect_live_topology()
                    br_obj = next((b for b in topo.get("bridges", []) if b["name"] == old_br), None)
                    if br_obj:
                        remaining = [p["name"] for p in br_obj.get("ports", []) if p["name"] != old_br]
                        if not remaining:
                            rc, out, err = self.run_cmd(["ovs-vsctl", "--if-exists", "del-br", old_br])
                            if rc != 0:
                                all_ok = False
                            results.append(
                                {
                                    "step": f"清理空闲原网桥 {old_br}",
                                    "command": f"ovs-vsctl --if-exists del-br {old_br}",
                                    "rc": rc,
                                    "stdout": out,
                                    "stderr": err,
                                }
                            )
                            if store:
                                status = "OK" if rc == 0 else f"FAIL(rc={rc})"
                                store.append_log(f"[{status}] ovs-vsctl --if-exists del-br {old_br}" + (f" | err={err}" if err else ""))

        if store:
            store.append_log(f"=== 应用结束：{'全部成功' if all_ok else '部分步骤失败'} ===")

        return {
            "ok": all_ok,
            "dry_run": False,
            "steps_total": len(results),
            "steps_executed": len(results),
            "results": results,
        }

    def capture_baseline(self, store: OVSConfigStore, force: bool = False) -> Optional[Dict[str, Any]]:
        """捕获系统基准 OVS 拓扑快照（严格排除 tap*/vnet* 等动态虚拟机端口）。"""
        if not force and store.load_baseline() is not None:
            return store.load_baseline()
        topo = self.collect_live_topology()
        if not topo.get("ovs_ready"):
            return None
        bridges_snap = []
        for br in topo.get("bridges", []):
            ports_snap = []
            for p in br.get("ports", []):
                if is_vm_protected_port(p["name"]):
                    continue
                ports_snap.append(
                    {
                        "name": p["name"],
                        "type": p.get("type", "system"),
                        "tag": p.get("tag"),
                        "trunks": p.get("trunks") or [],
                        "vlan_mode": p.get("vlan_mode", ""),
                        "ips": [ip for ip in (p.get("ips") or []) if ":" not in ip],
                        "state": p.get("state", "UP"),
                        "mtu": p.get("mtu", 1500),
                    }
                )
            bridges_snap.append(
                {
                    "name": br["name"],
                    "syno_managed": br.get("syno_managed", False),
                    "ports": ports_snap,
                }
            )
        baseline = {
            "captured_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "ovs_version": topo.get("ovs_version", ""),
            "bridges": bridges_snap,
            "physical_nics": topo.get("physical_nics", []),
        }
        store.save_baseline(baseline)
        store.append_log(f"已保存基准网络拓扑快照 baseline.json（包含 {len(bridges_snap)} 个网桥）")
        return baseline

    def reset_network(self, store: OVSConfigStore, mode: str = "baseline") -> Dict[str, Any]:
        """
        真正有效的一键重置（支持三种模式），全过程严格保护 tap*/vnet*/veth* 等虚拟机/容器网卡：
        - mode == "baseline": 恢复到首次运行/手动更新的基准拓扑快照 baseline.json（若无则自动降级为 rule 模式）
        - mode == "rule":     按群晖默认命名规则强制还原每个物理网口到同名网桥 (ethN -> ovs_ethN, bondN -> ovs_bondN)，
                              移除非基准自定义网桥/端口/Patch，保留全部 tap*/vnet* 虚拟机网卡
        - mode == "config_only": 仅备份并清空持久化配置，不改动当前实时网络
        """
        if mode not in ("baseline", "rule", "config_only"):
            mode = "baseline"

        actions: List[Dict[str, Any]] = []
        store.append_log(f"=== 开始执行一键重置 (mode={mode}) ===")

        def exec_step(desc: str, argv: List[str]) -> None:
            rc, out, err = self.run_cmd(argv)
            actions.append(
                {
                    "step": desc,
                    "command": " ".join(shlex.quote(a) for a in argv),
                    "rc": rc,
                    "stdout": out,
                    "stderr": err,
                }
            )
            store.append_log(f"[{'OK' if rc == 0 else 'ERR ' + str(rc)}] {desc}: {' '.join(argv)}" + (f" | {err}" if err else ""))

        if mode != "config_only":
            topo = self.collect_live_topology()
            baseline = store.load_baseline() if mode == "baseline" else None

            if mode == "baseline" and baseline and baseline.get("bridges"):
                # 1. 按基准快照重建所有基准网桥，并将每个基准端口（含 eth*/bond*）归位
                base_br_names = {b["name"] for b in baseline["bridges"]}
                base_ports_by_br: Dict[str, Set[str]] = {}
                live_port_map: Dict[str, Tuple[str, Dict[str, Any]]] = {}
                for lbr in topo.get("bridges", []):
                    for lp in lbr.get("ports", []):
                        live_port_map[lp["name"]] = (lbr["name"], lp)

                for b in baseline["bridges"]:
                    bname = b["name"]
                    base_ports_by_br[bname] = {p["name"] for p in b.get("ports", [])}
                    exec_step(f"确保基准网桥 {bname} 存在", ["ovs-vsctl", "--may-exist", "add-br", bname])
                    for p in b.get("ports", []):
                        pname = p["name"]
                        if is_vm_protected_port(pname):
                            continue
                        if pname == bname:
                            # 恢复网桥自身管理口 IP 与 UP 状态（兼容 Linux OVS internal 的 UNKNOWN operstate）
                            for ip_cidr in p.get("ips") or []:
                                exec_step(f"恢复网桥 {bname} IP {ip_cidr}", ["ip", "addr", "replace", ip_cidr, "dev", bname])
                            if p.get("state") in ("UP", "UNKNOWN"):
                                exec_step(f"启用网桥 {bname}", ["ip", "link", "set", "dev", bname, "up"])
                            continue
                        # 若端口已位于目标网桥且 VLAN/类型完全一致，跳过 del-port/add-port 避免管理口闪断
                        cur_br_name, cur_p = live_port_map.get(pname, ("", {}))
                        same_place = (
                            cur_br_name == bname
                            and cur_p.get("tag") == p.get("tag")
                            and sorted(cur_p.get("trunks") or []) == sorted(p.get("trunks") or [])
                            and (cur_p.get("vlan_mode") or "") == (p.get("vlan_mode") or "")
                            and (cur_p.get("type") or "system") == (p.get("type") or "system")
                        )
                        if not same_place:
                            argv = ["ovs-vsctl", "--if-exists", "del-port", pname, "--", "--may-exist", "add-port", bname, pname]
                            if p.get("tag") is not None:
                                argv.append(f"tag={p['tag']}")
                            if p.get("trunks"):
                                argv.append(f"trunks={','.join(str(t) for t in p['trunks'])}")
                            if p.get("vlan_mode"):
                                argv.append(f"vlan_mode={p['vlan_mode']}")
                            if p.get("type") == "internal":
                                argv.extend(["--", "set", "Interface", pname, "type=internal"])
                            exec_step(f"归位基准端口 {pname} -> {bname}", argv)
                        for ip_cidr in p.get("ips") or []:
                            exec_step(f"恢复端口 {pname} IP {ip_cidr}", ["ip", "addr", "replace", ip_cidr, "dev", pname])
                        if p.get("state") in ("UP", "UNKNOWN"):
                            exec_step(f"启用端口 {pname}", ["ip", "link", "set", "dev", pname, "up"])

                # 2. 清理基准快照中不存在的多余端口与网桥（严格跳过 tap*/vnet* 及承载虚拟机端口的网桥）
                live_after = self.collect_live_topology()
                for br in live_after.get("bridges", []):
                    bname = br["name"]
                    allowed_ports = base_ports_by_br.get(bname, set())
                    has_vm_port = False
                    for p in br.get("ports", []):
                        pname = p["name"]
                        if is_vm_protected_port(pname):
                            has_vm_port = True
                            continue
                        if pname == bname:
                            continue
                        if pname not in allowed_ports:
                            exec_step(f"清理非基准端口 {bname}/{pname}", ["ovs-vsctl", "--if-exists", "del-port", bname, pname])
                    if bname not in base_br_names and not has_vm_port:
                        exec_step(f"清理非基准自定义网桥 {bname}", ["ovs-vsctl", "--if-exists", "del-br", bname])
            else:
                # Rule-based Reset: ethN -> ovs_ethN, bondN -> ovs_bondN，保护全部 tap*/vnet*
                if mode == "baseline":
                    store.append_log("未找到基准快照 baseline.json，自动切换为群晖默认命名规则重置。")
                expected_bridges: Set[str] = set()
                for nic_obj in topo.get("physical_nics", []):
                    nic = nic_obj["name"]
                    if nic_obj.get("is_bond_slave"):
                        continue
                    def_br = f"ovs_{nic}"
                    expected_bridges.add(def_br)
                    exec_step(f"确保系统网桥 {def_br} 存在", ["ovs-vsctl", "--may-exist", "add-br", def_br])
                    already_clean = (
                        nic_obj.get("current_bridge") == def_br
                        and nic_obj.get("tag") is None
                        and not (nic_obj.get("trunks") or [])
                        and not (nic_obj.get("vlan_mode") or "")
                    )
                    if not already_clean:
                        exec_step(
                            f"归位物理网口 {nic} -> {def_br}",
                            ["ovs-vsctl", "--if-exists", "del-port", nic, "--", "--may-exist", "add-port", def_br, nic],
                        )
                    exec_step(f"启用网桥 {def_br}", ["ip", "link", "set", "dev", def_br, "up"])
                    exec_step(f"启用物理网口 {nic}", ["ip", "link", "set", "dev", nic, "up"])

                live_after = self.collect_live_topology()
                for br in live_after.get("bridges", []):
                    bname = br["name"]
                    has_vm_port = False
                    for p in br.get("ports", []):
                        pname = p["name"]
                        if is_vm_protected_port(pname):
                            has_vm_port = True
                            continue
                        if pname == bname or (bname == f"ovs_{pname}" and PHYS_NIC_RE.match(pname)):
                            continue
                        exec_step(f"清理自定义端口 {bname}/{pname}", ["ovs-vsctl", "--if-exists", "del-port", bname, pname])
                    if bname not in expected_bridges and not SYNO_MANAGED_BRIDGE_RE.match(bname) and not has_vm_port:
                        exec_step(f"清理自定义网桥 {bname}", ["ovs-vsctl", "--if-exists", "del-br", bname])

        # 保留健康检测设置与执行模式偏好以外的全部 OVS 自定义配置清零（并自动备份旧配置）
        old_cfg = store.load()
        old_settings = old_cfg.get("settings") or {}
        reset_cfg = default_config()
        reset_cfg["settings"]["health_check"] = old_settings.get("health_check", default_health_check())
        reset_cfg["settings"]["exec_mode"] = old_settings.get("exec_mode", "auto")
        saved = store.save(reset_cfg)
        store.append_log(f"=== 一键重置完成 (mode={mode})，原配置已备份至 backups/ ===")
        return {"mode": mode, "config": saved, "actions": actions}

    def probe_health_targets(self, targets: List[str], timeout_sec: int = 2) -> Dict[str, Any]:
        """对多个网关/目标 IP 执行单次 ping 探测并返回结果。"""
        timeout_sec = clamp_ping_timeout(timeout_sec)
        results = []
        any_ok = False
        for target in targets:
            if self.mock:
                ok = True if self._mock_ping_override is None else bool(self._mock_ping_override.get(target, True))
                results.append({"target": target, "reachable": ok, "rtt_ms": 0.8 if ok else None, "detail": "mock"})
                if ok:
                    any_ok = True
                continue
            rc, out, err = self.run_cmd(["ping", "-c", "1", "-W", str(timeout_sec), target], timeout=timeout_sec + 3)
            ok = rc == 0
            rtt = None
            if ok and out:
                m = re.search(r"time=([0-9.]+)\s*ms", out)
                if m:
                    rtt = float(m.group(1))
            if ok:
                any_ok = True
            results.append({"target": target, "reachable": ok, "rtt_ms": rtt, "detail": "" if ok else (err or "timeout")})
        return {
            "checked_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "any_reachable": any_ok,
            "all_reachable": all(r["reachable"] for r in results) if results else True,
            "results": results,
        }

    def delete_live_bridge(self, bridge: str, store: Optional[OVSConfigStore] = None) -> Tuple[bool, str]:
        bridge = validate_iface_name(bridge, "网桥名")
        if SYNO_MANAGED_BRIDGE_RE.match(bridge):
            return False, f"安全保护：禁止直接删除群晖核心管理网桥 '{bridge}'（如需还原全部网桥，请使用一键重置功能）。"
        topo = self.collect_live_topology()
        br_obj = next((b for b in topo.get("bridges", []) if b["name"] == bridge), None)
        if br_obj and any(is_vm_protected_port(p["name"]) for p in br_obj.get("ports", [])):
            return False, f"安全保护：网桥 '{bridge}' 上存在虚拟机端口 (tap*/vnet*)，禁止删除。"
        rc, _, err = self.run_cmd(["ovs-vsctl", "--if-exists", "del-br", bridge])
        if store:
            store.append_log(f"[{'OK' if rc == 0 else 'ERR'}] 删除实时网桥 {bridge}" + (f" | {err}" if err else ""))
        return rc == 0, err or "已删除网桥"

    def delete_live_port(self, bridge: str, port: str, store: Optional[OVSConfigStore] = None) -> Tuple[bool, str]:
        bridge = validate_iface_name(bridge, "网桥名")
        port = validate_iface_name(port, "端口名")
        if is_vm_protected_port(port):
            return False, f"安全保护：禁止移除虚拟机/容器接口 '{port}'。"
        if port == bridge:
            return False, f"安全保护：禁止移除网桥自身管理口 '{port}'。"
        rc, _, err = self.run_cmd(["ovs-vsctl", "--if-exists", "del-port", bridge, port])
        if store:
            store.append_log(f"[{'OK' if rc == 0 else 'ERR'}] 移除实时端口 {bridge}/{port}" + (f" | {err}" if err else ""))
        return rc == 0, err or "已移除端口"

    def wait_and_restore(self, store: OVSConfigStore) -> Dict[str, Any]:
        """开机恢复入口：加文件锁防并发重入，等待 OVS 与基础网桥就绪，记录首次基准快照并应用持久化配置。"""
        store.ensure_dirs()
        lock_path = store.config_path.parent / "restore.lock"
        lock_fh = lock_path.open("w", encoding="utf-8")
        try:
            try:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                store.append_log("检测到另一个开机恢复实例正在运行，跳过重复执行。")
                return {"ok": True, "skipped": True, "reason": "already_running"}

            cfg = store.load()
            settings = cfg.get("settings") or {}
            if not settings.get("restore_on_boot", True):
                store.append_log("开机自动恢复已禁用，跳过执行。")
                return {"ok": True, "skipped": True}

            timeout = int(settings.get("wait_timeout_sec", 90))
            required_bridges = set(settings.get("wait_bridges") or [])
            for p in cfg.get("ports") or []:
                if p.get("enabled", True) and SYNO_MANAGED_BRIDGE_RE.match(p.get("bridge", "")):
                    required_bridges.add(p["bridge"])
            for nb in cfg.get("nic_bindings") or []:
                if nb.get("enabled", True) and SYNO_MANAGED_BRIDGE_RE.match(nb.get("target_bridge", "")):
                    required_bridges.add(nb["target_bridge"])

            store.append_log(
                f"开机恢复启动：最长等待 {timeout}s，需就绪的基础网桥: {sorted(required_bridges) or '任意'}"
            )
            deadline = time.time() + timeout
            ready = False
            while time.time() < deadline:
                if self.is_ovs_ready():
                    topo = self.collect_live_topology()
                    live_brs = {b["name"] for b in topo.get("bridges", [])}
                    if required_bridges.issubset(live_brs):
                        ready = True
                        break
                time.sleep(2)

            if ready:
                # 首次开机若尚无 baseline.json，在应用自定义配置前先抓一次干净的系统基准快照！
                self.capture_baseline(store, force=False)
                store.append_log("OVS 服务及依赖网桥已就绪，开始下发持久化配置...")
            else:
                store.append_log(f"等待超时 ({timeout}s)：OVS 或基础网桥 {sorted(required_bridges)} 未全部就绪，仍尝试执行恢复。")

            return self.apply_config(cfg, store=store, dry_run=False)
        finally:
            try:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            lock_fh.close()


def snapshot_live_to_config(topo: Dict[str, Any], existing_cfg: Dict[str, Any]) -> Dict[str, Any]:
    """将当前系统中非默认的网口归属、自定义网桥、内部 VLAN 端口与 Patch 端口快照合并到持久化配置。"""
    merged = copy.deepcopy(existing_cfg)
    existing_brs = {b["name"] for b in merged.get("bridges", [])}
    existing_nics = {n["nic"] for n in merged.get("nic_bindings", [])}
    existing_ports = {p["name"] for p in merged.get("ports", [])}
    existing_patches = {(pl["port_a"], pl["port_b"]) for pl in merged.get("patch_links", [])}
    seen_patch_pairs = set()

    # 导入跨网桥的物理网口绑定（例如 eth1 当前在 ovs_eth0 而非默认的 ovs_eth1）
    for nic_obj in topo.get("physical_nics", []):
        nic = nic_obj["name"]
        cur_br = nic_obj.get("current_bridge", "")
        def_br = nic_obj.get("default_bridge", f"ovs_{nic}")
        if cur_br and cur_br != def_br and nic not in existing_nics and not nic_obj.get("is_bond_slave"):
            merged.setdefault("nic_bindings", []).append(
                {
                    "nic": nic,
                    "target_bridge": cur_br,
                    "tag": nic_obj.get("tag"),
                    "trunks": nic_obj.get("trunks") or [],
                    "vlan_mode": nic_obj.get("vlan_mode", ""),
                    "mtu": nic_obj.get("mtu") if nic_obj.get("mtu") and nic_obj.get("mtu") != 1500 else None,
                    "flush_nic_ip": True,
                    "remove_old_empty_bridge": False,
                    "enabled": True,
                    "comment": "从实时拓扑导入",
                }
            )
            existing_nics.add(nic)

    for br in topo.get("bridges", []):
        br_name = br["name"]
        if not br.get("syno_managed") and br_name not in existing_brs:
            merged.setdefault("bridges", []).append(
                {
                    "name": br_name,
                    "parent": "",
                    "vlan": None,
                    "fail_mode": br.get("fail_mode", ""),
                    "stp_enable": bool(br.get("stp_enable", False)),
                    "enabled": True,
                    "comment": "从实时拓扑导入",
                }
            )
            existing_brs.add(br_name)

        for p in br.get("ports", []):
            pname = p["name"]
            ptype = p.get("type", "system")
            if pname == br_name or PHYS_NIC_RE.match(pname) or is_vm_protected_port(pname):
                continue
            if ptype == "patch" and p.get("peer"):
                pair_key = tuple(sorted([pname, p["peer"]]))
                if pair_key not in seen_patch_pairs:
                    peer_br = ""
                    peer_tag = None
                    for b2 in topo.get("bridges", []):
                        for p2 in b2.get("ports", []):
                            if p2["name"] == p["peer"]:
                                peer_br = b2["name"]
                                peer_tag = p2.get("tag")
                                break
                    if peer_br and (pname, p["peer"]) not in existing_patches and (p["peer"], pname) not in existing_patches:
                        merged.setdefault("patch_links", []).append(
                            {
                                "bridge_a": br_name,
                                "port_a": pname,
                                "bridge_b": peer_br,
                                "port_b": p["peer"],
                                "tag_a": p.get("tag"),
                                "tag_b": peer_tag,
                                "enabled": True,
                                "comment": "从实时拓扑导入",
                            }
                        )
                        existing_patches.add((pname, p["peer"]))
                    seen_patch_pairs.add(pair_key)
                continue

            if pname not in existing_ports and (ptype == "internal" or p.get("tag") is not None or p.get("trunks")):
                ipv4 = next((ip for ip in (p.get("ips") or []) if ":" not in ip), "")
                merged.setdefault("ports", []).append(
                    {
                        "bridge": br_name,
                        "name": pname,
                        "type": "internal" if ptype == "internal" else "system",
                        "tag": p.get("tag"),
                        "trunks": p.get("trunks") or [],
                        "vlan_mode": p.get("vlan_mode", ""),
                        "ip_cidr": ipv4,
                        "gateway": "",
                        "mtu": p.get("mtu") if p.get("mtu") and p.get("mtu") != 1500 else None,
                        "link_up": p.get("state") in ("UP", "UNKNOWN"),
                        "enabled": True,
                        "comment": "从实时拓扑导入",
                    }
                )
                existing_ports.add(pname)

    return validate_config(merged)
