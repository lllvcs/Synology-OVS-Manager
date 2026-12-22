#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
Synology DSM 7 OVS Manager AgentBridge 与本地 Mock 预览服务器 (v2.1.1)。
支持双提权方案：
  1. SimplePermissionManager (spm-exec) 直连 Root 模式：绕过 Agent 守护进程直接执行 OVS 操作；
  2. 传统 Root Agent 常驻代理模式：通过本地 Unix Socket 通信，内置 24h 健康检测看门狗。
"""

import argparse
import json
import mimetypes
import os
import pwd
import socket
import stat
import subprocess
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse

SCRIPT_DIR = Path(__file__).resolve().parent
WEB_DIR = SCRIPT_DIR.parent / "ui"
sys.path.insert(0, str(SCRIPT_DIR))

from ovs_core import (  # noqa: E402
    APP_VERSION,
    DEFAULT_CONFIG_PATH,
    DEFAULT_LOG_PATH,
    OVSConfigStore,
    OVSExecutor,
    clamp_max_lines,
    clamp_ping_timeout,
    export_shell_script,
    generate_plan,
    snapshot_live_to_config,
    validate_health_targets,
)

DEFAULT_SOCKET_PATH = os.environ.get("OVS_MANAGER_SOCKET", "/run/ovs-manager/agent.sock")
DEFAULT_SPM_EXEC = os.environ.get("OVS_SPM_EXEC", "/usr/local/bin/spm-exec")
SPM_HELPER_SCRIPT = str(SCRIPT_DIR / "ovs_spm_exec.py")
DEFAULT_PORT = int(os.environ.get("OVS_MANAGER_PORT", "18480"))
DEFAULT_HOST = os.environ.get("OVS_MANAGER_HOST", "127.0.0.1")


class AgentBridge:
    """负责将 API 请求路由至 SimplePermissionManager (spm-exec) 直连 Root 或 Root Agent。"""

    def __init__(
        self,
        socket_path: str,
        store: OVSConfigStore,
        mock: bool = False,
        spm_exec_path: Optional[str] = None,
    ):
        self.socket_path = socket_path
        self.store = store
        self.mock = mock
        self.spm_exec_path = spm_exec_path or os.environ.get("OVS_SPM_EXEC", DEFAULT_SPM_EXEC)
        self.local_executor = OVSExecutor(mock=mock)

    def _get_exec_mode_pref(self) -> str:
        try:
            cfg = self.store.load()
            pref = str((cfg.get("settings") or {}).get("exec_mode", "auto")).strip()
            return pref if pref in ("auto", "spm_direct", "root_agent") else "auto"
        except Exception:
            return "auto"

    def _check_spm_binary(self) -> Tuple[bool, bool, str]:
        """返回 (spm_installed, spm_active, detail)。"""
        path = self.spm_exec_path
        if not path or not os.path.exists(path):
            return False, False, ""
        # 测试环境下如果通过 OVS_SPM_EXEC 指向自定义脚本，允许跳过 root:root 6755 严格校验
        is_custom_test_bin = path != "/usr/local/bin/spm-exec"
        try:
            st = os.stat(path)
            if is_custom_test_bin:
                return True, os.access(path, os.X_OK), ""
            mode = stat.S_IMODE(st.st_mode)
            active = (st.st_uid == 0 and st.st_gid == 0 and mode == 0o6755)
            if not active:
                return True, False, f"spm-exec 权限未激活（当前 {oct(mode)}，需在权限管理器中点击激活为 6755）"
            return True, True, ""
        except OSError as exc:
            return True, False, str(exc)

    @staticmethod
    def _strip_internal(resp: Dict[str, Any]) -> Dict[str, Any]:
        return {k: v for k, v in resp.items() if not k.startswith("_")}

    @staticmethod
    def _timeout_for_action(action: str, default: float) -> float:
        if action in ("apply", "reset", "setup_persistence", "cleanup_services"):
            return max(default, 60.0)
        return default

    def _call_spm(
        self,
        action: str,
        params: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        installed, active, err = self._check_spm_binary()
        if not installed or not active:
            return None
        eff_timeout = self._timeout_for_action(action, 30.0) if timeout is None else timeout
        cmd = [
            self.spm_exec_path,
            SPM_HELPER_SCRIPT,
            "--config",
            str(self.store.config_path),
            "--log",
            str(self.store.log_path),
        ]
        if self.mock:
            cmd.append("--mock")
        payload = json.dumps({"action": action, "params": params or {}}, ensure_ascii=False)
        try:
            proc = subprocess.run(
                cmd,
                input=payload,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=eff_timeout,
            )
            out = (proc.stdout or "").strip()
            err_out = (proc.stderr or "").strip()
            if proc.returncode != 0:
                msg = out or err_out or f"spm-exec 退出码 {proc.returncode}"
                return {"ok": False, "error": f"SPM 未授权或执行失败: {msg}", "_spm_transport_error": True}
            if not out:
                return {"ok": False, "error": err_out or "spm-exec 返回空输出", "_spm_transport_error": True}
            # 取最后一行 JSON（忽略 spm-exec 可能打印的前置提示）
            last_line = out.splitlines()[-1].strip()
            parsed = json.loads(last_line)
            if isinstance(parsed, dict):
                return parsed
            return {"ok": False, "error": "spm-exec 返回非 JSON 对象", "_spm_transport_error": True}
        except subprocess.TimeoutExpired:
            return {
                "ok": False,
                "error": f"spm-exec 执行超时 ({int(eff_timeout)}s)，请检查日志确认实际执行状态",
                "_spm_timeout": True,
            }
        except Exception as exc:
            return {"ok": False, "error": f"spm-exec 调用异常: {exc}", "_spm_transport_error": True}

    def _call_socket(
        self,
        action: str,
        params: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        if self.mock or not os.path.exists(self.socket_path):
            return None
        eff_timeout = self._timeout_for_action(action, 25.0) if timeout is None else timeout
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(eff_timeout)
                sock.connect(self.socket_path)
                payload = (json.dumps({"action": action, "params": params or {}}, ensure_ascii=False) + "\n").encode("utf-8")
                sock.sendall(payload)
                chunks = []
                while True:
                    buf = sock.recv(65536)
                    if not buf:
                        break
                    chunks.append(buf)
                    if b"\n" in buf:
                        break
            raw = b"".join(chunks).decode("utf-8").strip()
            return json.loads(raw) if raw else {"ok": False, "error": "Root Agent 返回空响应"}
        except (socket.timeout, TimeoutError):
            # 区分超时与服务不可达：超时直接返回明确错误，绝不返回 None 防止 auto 模式重复执行
            return {
                "ok": False,
                "error": f"Root Agent 执行超时 ({int(eff_timeout)}s)，请检查日志确认实际执行状态（已阻止重复执行）",
            }
        except PermissionError:
            return {"ok": False, "error": f"无权限访问 {self.socket_path}，请重新运行 setup-root-agent.sh"}
        except OSError:
            return None

    def _is_boot_restore_installed(self) -> bool:
        return (
            os.path.exists("/etc/systemd/system/ovs-manager-restore.service")
            or os.path.exists("/usr/local/etc/rc.d/S99ovs-manager.sh")
        )

    def get_status(self) -> Dict[str, Any]:
        exec_mode_pref = self._get_exec_mode_pref()
        spm_installed, spm_active, spm_bin_err = self._check_spm_binary()
        boot_restore = self._is_boot_restore_installed()

        try:
            cgi_user = pwd.getpwuid(os.geteuid()).pw_name
        except KeyError:
            cgi_user = str(os.geteuid())

        base = {
            "version": APP_VERSION,
            "package_name": "ovs_manager",
            "exec_mode_pref": exec_mode_pref,
            "spm_installed": spm_installed,
            "spm_active": spm_active,
            "spm_authorized": False,
            "spm_error": spm_bin_err,
            "agent_connected": False,
            "agent_error": "",
            "boot_restore_installed": boot_restore,
            "cgi_uid": os.geteuid(),
            "cgi_user": cgi_user,
            "setup_command": "sudo /var/packages/ovs_manager/target/bin/setup-root-agent.sh",
            "restore_only_command": "sudo /var/packages/ovs_manager/target/bin/setup-root-agent.sh --restore-only",
            "config_path": str(self.store.config_path),
        }

        if self.mock:
            base.update(
                {
                    "mode": "mock",
                    "agent_connected": True,
                    "spm_installed": True,
                    "spm_active": True,
                    "spm_authorized": True,
                    "boot_restore_installed": True,
                    "can_apply": True,
                }
            )
            return base

        # 检测 Root Agent 状态
        sock_ping = self._call_socket("ping")
        agent_ok = bool(sock_ping and sock_ping.get("ok"))
        base["agent_connected"] = agent_ok
        if isinstance(sock_ping, dict) and not agent_ok:
            base["agent_error"] = sock_ping.get("error", "")

        # 检测 SimplePermissionManager (spm-exec) 直连授权状态
        spm_ok = False
        if spm_installed and spm_active:
            spm_ping = self._call_spm("ping", timeout=5.0)
            if spm_ping and spm_ping.get("ok"):
                # 真实环境下要求 euid == 0；自定义测试脚本环境下只要 ping ok 即可
                euid = (spm_ping.get("data") or {}).get("euid", -1)
                if self.spm_exec_path != "/usr/local/bin/spm-exec" or euid == 0:
                    spm_ok = True
                else:
                    base["spm_error"] = f"spm-exec 未以 root 运行 (euid={euid})，请在权限管理器中勾选授权 ovs_manager"
            elif isinstance(spm_ping, dict):
                base["spm_error"] = spm_ping.get("error", "未在权限管理器中勾选授权 ovs_manager")
        base["spm_authorized"] = spm_ok

        # 根据用户偏好选择生效模式
        active_mode = "unprivileged"
        if exec_mode_pref == "spm_direct":
            if spm_ok:
                active_mode = "spm_direct"
            elif os.geteuid() == 0:
                active_mode = "direct_root"
        elif exec_mode_pref == "root_agent":
            if agent_ok:
                active_mode = "root_agent"
            elif os.geteuid() == 0:
                active_mode = "direct_root"
        else:  # auto
            if spm_ok and not agent_ok:
                active_mode = "spm_direct"
            elif agent_ok:
                active_mode = "root_agent"
            elif spm_ok:
                active_mode = "spm_direct"
            elif os.geteuid() == 0:
                active_mode = "direct_root"

        base["mode"] = active_mode
        base["can_apply"] = active_mode in ("spm_direct", "root_agent", "direct_root", "mock")
        return base

    def _route_privileged(self, action: str, params: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """按执行模式偏好将请求路由至 SPM 或 Root Agent。返回 None 表示无可用特权后端可回退本地。"""
        if self.mock:
            return None
        pref = self._get_exec_mode_pref()
        readonly_offline_ok = action in ("get_config", "plan", "export_script", "logs", "baseline_get")
        if pref == "spm_direct":
            spm_resp = self._call_spm(action, params)
            if spm_resp is not None:
                if not spm_resp.get("_spm_transport_error") or not readonly_offline_ok:
                    return self._strip_internal(spm_resp)
            return None
        if pref == "root_agent":
            sock_resp = self._call_socket(action, params)
            if sock_resp is not None:
                return sock_resp
            return None
        # auto: 优先已连接的 root_agent（具备 24h 看门狗），否则通过 spm-exec 直连
        sock_resp = self._call_socket(action, params)
        if sock_resp is not None:
            return sock_resp
        spm_resp = self._call_spm(action, params)
        if spm_resp is not None:
            # 只要 SPM 实际执行并返回了业务结果（或超时），就应直接返回，绝不吞掉真实错误
            if not spm_resp.get("_spm_transport_error"):
                return self._strip_internal(spm_resp)
        return None

    def request(self, action: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        params = params or {}

        # 特殊操作：切换执行模式偏好（优先路由至 SPM / Agent 以 root 写配置，避免纯 SPM 模式下 CGI 写盘无权限）
        if action == "set_exec_mode":
            new_mode = str(params.get("exec_mode", "auto")).strip()
            if new_mode not in ("auto", "spm_direct", "root_agent"):
                return {"ok": False, "error": f"无效的执行模式: {new_mode}"}
            if not self.mock:
                # 优先尝试当前可用的特权通道（无论当前偏好是什么，先试当前偏好再试另一通道）
                routed = self._route_privileged("set_exec_mode", {"exec_mode": new_mode})
                if routed is None:
                    routed = self._call_socket("set_exec_mode", {"exec_mode": new_mode})
                if routed is None:
                    spm_try = self._call_spm("set_exec_mode", {"exec_mode": new_mode})
                    if spm_try is not None and not spm_try.get("_spm_transport_error"):
                        routed = self._strip_internal(spm_try)
                if routed is not None:
                    if not routed.get("ok"):
                        return routed
                    return {
                        "ok": True,
                        "data": {
                            "exec_mode": (routed.get("data") or {}).get("exec_mode", new_mode),
                            "status": self.get_status(),
                        },
                    }
            try:
                cfg = self.store.load()
                cfg.setdefault("settings", {})["exec_mode"] = new_mode
                saved = self.store.save(cfg)
                return {"ok": True, "data": {"exec_mode": saved["settings"]["exec_mode"], "status": self.get_status()}}
            except Exception as exc:
                return {"ok": False, "error": str(exc)}

        # 通过 SPM 直接部署开机持久化服务或完整 Agent（零 SSH）
        if action == "spm_setup_persistence":
            restore_only = bool(params.get("restore_only", True))
            if self.mock:
                return {
                    "ok": True,
                    "data": {
                        "message": "[Mock] 已通过 SimplePermissionManager 完成服务部署",
                        "restore_only": restore_only,
                    },
                }
            spm_resp = self._call_spm("setup_persistence", {"restore_only": restore_only}, timeout=60.0)
            if spm_resp is None:
                return {"ok": False, "error": "未检测到已激活的 SimplePermissionManager (/usr/local/bin/spm-exec)。"}
            return self._strip_internal(spm_resp)

        routed = self._route_privileged(action, params)
        if routed is not None:
            return routed

        can_exec_ovs = self.mock or os.geteuid() == 0

        if action == "topology":
            if can_exec_ovs:
                return {"ok": True, "data": self.local_executor.collect_live_topology()}
            return {
                "ok": True,
                "data": {
                    "ovs_ready": False,
                    "mock_mode": False,
                    "ovs_version": "",
                    "bridges": [],
                    "physical_nics": [],
                    "raw_show": "",
                    "error": "尚未完成 Root 授权（未连接 Root 代理且未通过权限管理器授权）。请前往「初次安装设置」选择授权方案。",
                },
            }

        if action == "get_config":
            return {"ok": True, "data": self.store.load()}

        if action == "save_config":
            try:
                saved = self.store.save(params.get("config"))
                return {"ok": True, "data": saved}
            except Exception as exc:
                return {"ok": False, "error": str(exc)}

        if action == "plan":
            try:
                cfg = params.get("config") or self.store.load()
                return {"ok": True, "data": generate_plan(cfg)}
            except Exception as exc:
                return {"ok": False, "error": str(exc)}

        if action == "export_script":
            try:
                cfg = params.get("config") or self.store.load()
                return {"ok": True, "data": {"script": export_shell_script(cfg)}}
            except Exception as exc:
                return {"ok": False, "error": str(exc)}

        if action == "logs":
            return {"ok": True, "data": {"logs": self.store.read_logs(clamp_max_lines(params.get("max_lines", 200)))}}

        if action == "baseline_get":
            return {"ok": True, "data": self.store.load_baseline()}

        if action == "baseline_capture":
            if not can_exec_ovs:
                return {"ok": False, "error": "需完成 Root 授权（权限管理器或 Root 代理）后才能捕获系统基准快照。"}
            base = self.local_executor.capture_baseline(self.store, force=True)
            if not base:
                return {"ok": False, "error": "OVS 未就绪，无法捕获基准快照"}
            return {"ok": True, "data": base}

        if action == "health_status":
            cfg = self.store.load()
            hc = (cfg.get("settings") or {}).get("health_check") or {}
            return {
                "ok": True,
                "data": {
                    "enabled": bool(hc.get("enabled", False)),
                    "targets": hc.get("targets") or [],
                    "interval_sec": int(hc.get("interval_sec", 15)),
                    "fail_threshold": int(hc.get("fail_threshold", 4)),
                    "action": hc.get("action", "rollback_last"),
                    "consecutive_failures": 0,
                    "status": "healthy" if hc.get("enabled") else "disabled",
                    "last_probe": None,
                    "last_recovery_at": "",
                    "last_recovery_action": "",
                    "last_recovery_reason": "",
                },
            }

        if action == "health_probe":
            try:
                cfg = self.store.load()
                hc = (cfg.get("settings") or {}).get("health_check") or {}
                targets = validate_health_targets(params.get("targets") or hc.get("targets") or [])
                if not targets:
                    return {"ok": False, "error": "请先至少填写一个网关或检测 IP"}
                timeout_sec = clamp_ping_timeout(params.get("ping_timeout_sec") or hc.get("ping_timeout_sec") or 2)
                return {"ok": True, "data": self.local_executor.probe_health_targets(targets, timeout_sec=timeout_sec)}
            except Exception as exc:
                return {"ok": False, "error": str(exc)}

        if action == "apply":
            try:
                cfg = params.get("config")
                dry_run = bool(params.get("dry_run", False))
                save_first = bool(params.get("save", True))
                if dry_run:
                    target_cfg = cfg if cfg is not None else self.store.load()
                    return {"ok": True, "data": self.local_executor.apply_config(target_cfg, dry_run=True)}
                if not can_exec_ovs:
                    return {"ok": False, "error": "当前处于未授权模式，请前往「初次安装设置」完成权限管理器授权或执行初始化脚本。"}
                if cfg is not None and save_first:
                    self.store.save_last_good(self.store.load())
                    cfg = self.store.save(cfg)
                elif cfg is None:
                    cfg = self.store.load()
                return {"ok": True, "data": self.local_executor.apply_config(cfg, store=self.store, dry_run=False)}
            except Exception as exc:
                return {"ok": False, "error": str(exc)}

        if action == "reset":
            mode = str(params.get("mode") or "baseline")
            if mode != "config_only" and not can_exec_ovs:
                return {"ok": False, "error": "需完成 Root 授权后才能重置系统网卡与网桥（未授权模式下仅支持“仅清空配置”）。"}
            return {"ok": True, "data": self.local_executor.reset_network(self.store, mode=mode)}

        if action == "snapshot":
            if not can_exec_ovs:
                return {"ok": False, "error": "需完成 Root 授权后才能从系统实时拓扑导入快照。"}
            topo = self.local_executor.collect_live_topology()
            merged = snapshot_live_to_config(topo, self.store.load())
            saved = self.store.save(merged)
            return {"ok": True, "data": saved}

        if action == "delete_bridge":
            if not can_exec_ovs:
                return {"ok": False, "error": "需完成 Root 授权后才能执行删除操作。"}
            ok, msg = self.local_executor.delete_live_bridge(params.get("bridge", ""), store=self.store)
            return {"ok": ok, "message": msg, "data": {"message": msg}, "error": "" if ok else msg}

        if action == "delete_port":
            if not can_exec_ovs:
                return {"ok": False, "error": "需完成 Root 授权后才能执行删除操作。"}
            ok, msg = self.local_executor.delete_live_port(params.get("bridge", ""), params.get("port", ""), store=self.store)
            return {"ok": ok, "message": msg, "data": {"message": msg}, "error": "" if ok else msg}

        return {"ok": False, "error": f"不支持的 API 操作: {action}"}


class OVSWebServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, server_address, handler_cls, bridge: AgentBridge, web_dir: Path):
        self.bridge = bridge
        self.web_dir = web_dir
        super().__init__(server_address, handler_cls)


class OVSWebHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def _send_json(self, data: Dict[str, Any], status: int = HTTPStatus.OK) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(min(length, 4 * 1024 * 1024))
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        bridge: AgentBridge = self.server.bridge  # type: ignore[attr-defined]

        if path == "/api/status":
            self._send_json({"ok": True, "data": bridge.get_status()})
            return
        if path == "/api/topology":
            self._send_json(bridge.request("topology"))
            return
        if path == "/api/config":
            self._send_json(bridge.request("get_config"))
            return
        if path == "/api/baseline":
            self._send_json(bridge.request("baseline_get"))
            return
        if path == "/api/health":
            self._send_json(bridge.request("health_status"))
            return
        if path == "/api/logs":
            qs = parse_qs(parsed.query)
            max_lines = clamp_max_lines(qs.get("lines", ["200"])[0])
            self._send_json(bridge.request("logs", {"max_lines": max_lines}))
            return
        if path == "/api/export-script":
            self._send_json(bridge.request("export_script"))
            return

        rel = "assets/index.html" if path in ("/", "") else path.lstrip("/")
        web_dir: Path = self.server.web_dir  # type: ignore[attr-defined]
        web_root = str(web_dir.resolve())
        target = (web_dir / rel).resolve()
        try:
            in_root = os.path.commonpath([web_root, str(target)]) == web_root
        except ValueError:
            in_root = False
        if not in_root or not target.is_file() or target.suffix in (".cgi", ".py"):
            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
            return
        ctype, _ = mimetypes.guess_type(str(target))
        ctype = ctype or "application/octet-stream"
        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json", "image/svg+xml"):
            self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        else:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        bridge: AgentBridge = self.server.bridge  # type: ignore[attr-defined]
        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json({"ok": False, "error": f"JSON 解析失败: {exc}"}, status=HTTPStatus.BAD_REQUEST)
            return

        routes = {
            "/api/config": "save_config",
            "/api/plan": "plan",
            "/api/apply": "apply",
            "/api/snapshot": "snapshot",
            "/api/baseline-capture": "baseline_capture",
            "/api/reset": "reset",
            "/api/health-probe": "health_probe",
            "/api/live/delete-bridge": "delete_bridge",
            "/api/live/delete-port": "delete_port",
            "/api/export-script": "export_script",
            "/api/exec-mode": "set_exec_mode",
            "/api/spm-setup": "spm_setup_persistence",
        }
        action = routes.get(path)
        if not action:
            self._send_json({"ok": False, "error": "API 路径不存在"}, status=HTTPStatus.NOT_FOUND)
            return

        resp = bridge.request(action, body)
        status = HTTPStatus.OK if resp.get("ok") else HTTPStatus.BAD_REQUEST
        self._send_json(resp, status=status)


def main() -> int:
    parser = argparse.ArgumentParser(description="Synology DSM 7 OVS Manager Local Mock Preview")
    parser.add_argument("--host", default=DEFAULT_HOST, help="监听地址（默认仅 127.0.0.1）")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="监听端口")
    parser.add_argument("--socket", default=DEFAULT_SOCKET_PATH, help="Root Agent Unix Socket 路径")
    parser.add_argument("--config", default=DEFAULT_CONFIG_PATH, help="持久化 JSON 配置文件路径")
    parser.add_argument("--log", default=DEFAULT_LOG_PATH, help="日志文件路径")
    parser.add_argument("--mock", action="store_true", help="启用 Mock 演示模式")
    args = parser.parse_args()

    store = OVSConfigStore(config_path=args.config, log_path=args.log)
    bridge = AgentBridge(socket_path=args.socket, store=store, mock=args.mock)
    if args.mock:
        bridge.local_executor.capture_baseline(store, force=False)
    server = OVSWebServer((args.host, args.port), OVSWebHandler, bridge=bridge, web_dir=WEB_DIR)
    print(f"Local Mock Preview listening on http://{args.host}:{args.port} (mock={args.mock})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
