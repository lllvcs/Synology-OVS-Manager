#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
Synology DSM 7 OVS Privileged Root Agent, Health Watchdog & Boot Restore CLI (v2.1.1).

特性：
- 首次启动自动捕获基准拓扑快照 baseline.json（保护 tap*/vnet* 虚拟机端口）
- 内置独立 HealthWatchdog 线程：定时 ping 多个网关地址，支持启动宽限期与进程内互斥锁，连续失联达阈值后自动先重置基准再回滚上一次良好配置
- 内核级 SO_PEERCRED UID 鉴权（收紧白名单与 0660 组权限）+ 子线程 SIGTERM 优雅退出（无主线程死锁）
"""

import argparse
import datetime
import grp
import json
import os
import pwd
import signal
import socket
import socketserver
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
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
ALLOWED_USERNAMES = ("root", "http", "ovs_manager", "system", "Synology")


def build_allowed_uids() -> Set[int]:
    uids: Set[int] = {0, os.geteuid()}
    for name in ALLOWED_USERNAMES:
        try:
            uids.add(pwd.getpwnam(name).pw_uid)
        except KeyError:
            pass
    return uids


class HealthWatchdog:
    """多网关连通性看门狗：持续失联时自动回滚配置或重置基准，确保管理网络可恢复。"""

    def __init__(
        self,
        store: OVSConfigStore,
        executor: OVSExecutor,
        op_lock: Optional[threading.RLock] = None,
        startup_grace_sec: int = 0,
    ):
        self.store = store
        self.executor = executor
        self.op_lock = op_lock or threading.RLock()
        self.startup_grace_sec = max(0, int(startup_grace_sec))
        self._started_at = time.monotonic()
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self.state: Dict[str, Any] = {
            "enabled": False,
            "consecutive_failures": 0,
            "fail_threshold": 4,
            "last_probe": None,
            "last_recovery_at": "",
            "last_recovery_action": "",
            "last_recovery_reason": "",
            "status": "disabled",  # disabled | grace | healthy | degraded | recovering
        }
        self._last_recovery_ts: float = 0.0

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, name="ovs-health-watchdog", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def get_status(self) -> Dict[str, Any]:
        cfg = self.store.load()
        hc = (cfg.get("settings") or {}).get("health_check") or {}
        with self._lock:
            snap = dict(self.state)
        snap["enabled"] = bool(hc.get("enabled", False))
        snap["targets"] = hc.get("targets") or []
        snap["interval_sec"] = int(hc.get("interval_sec", 15))
        snap["fail_threshold"] = int(hc.get("fail_threshold", 4))
        snap["action"] = hc.get("action", "rollback_last")
        if not snap["enabled"]:
            snap["status"] = "disabled"
        return snap

    def run_once(self) -> Dict[str, Any]:
        cfg = self.store.load()
        hc = (cfg.get("settings") or {}).get("health_check") or {}
        targets = hc.get("targets") or []
        timeout_sec = int(hc.get("ping_timeout_sec", 2))
        probe = self.executor.probe_health_targets(targets, timeout_sec=timeout_sec)
        with self._lock:
            self.state["last_probe"] = probe
        return probe

    def _trigger_recovery(self, hc: Dict[str, Any], fail_count: int) -> None:
        action = hc.get("action", "rollback_last")
        reason = f"网关目标 {hc.get('targets')} 连续 {fail_count} 次探测失败"
        self.store.append_log(f"!!! [健康检测告警] {reason}，触发自动恢复策略: {action} !!!")
        with self._lock:
            self.state["status"] = "recovering"

        recovered_action = action
        try:
            with self.op_lock:
                if action == "rollback_last":
                    last_good = self.store.load_last_good()
                    if last_good:
                        # 必须先复位基准以撤销错误新增的网口/网桥，再重新应用 last-good 配置
                        self.store.append_log("[健康检测] 正在先复位基准拓扑并回滚至上一次良好配置 last-good-config.json ...")
                        self.executor.reset_network(self.store, mode="baseline")
                        saved_good = self.store.save(last_good)
                        self.executor.apply_config(saved_good, store=self.store, dry_run=False)
                    else:
                        self.store.append_log("[健康检测] 未找到 last-good-config.json，自动升级为恢复基准快照 baseline.json ...")
                        recovered_action = "reset_baseline"
                        self.executor.reset_network(self.store, mode="baseline")
                elif action == "reset_baseline":
                    self.executor.reset_network(self.store, mode="baseline")
                else:
                    self.executor.reset_network(self.store, mode="rule")
        except Exception as exc:
            self.store.append_log(f"[健康检测] 自动恢复执行异常: {exc}")

        self._last_recovery_ts = time.time()
        with self._lock:
            self.state["consecutive_failures"] = 0
            self.state["last_recovery_at"] = datetime.datetime.now().isoformat(timespec="seconds")
            self.state["last_recovery_action"] = recovered_action
            self.state["last_recovery_reason"] = reason
            self.state["status"] = "degraded"

    def tick(self) -> int:
        """执行一轮检测并返回下一轮等待秒数。"""
        cfg = self.store.load()
        hc = (cfg.get("settings") or {}).get("health_check") or {}
        if not hc.get("enabled") or not hc.get("targets"):
            with self._lock:
                self.state["enabled"] = False
                self.state["consecutive_failures"] = 0
                self.state["status"] = "disabled"
            return 5

        interval = max(5, int(hc.get("interval_sec", 15)))
        elapsed = time.monotonic() - self._started_at
        if self.startup_grace_sec > 0 and elapsed < self.startup_grace_sec:
            remaining = max(1, int(self.startup_grace_sec - elapsed))
            with self._lock:
                self.state["enabled"] = True
                self.state["consecutive_failures"] = 0
                self.state["status"] = "grace"
            return min(interval, remaining)

        targets = hc["targets"]
        threshold = max(2, int(hc.get("fail_threshold", 4)))
        timeout_sec = clamp_ping_timeout(hc.get("ping_timeout_sec", 2))
        require_all_fail = bool(hc.get("require_all_fail", True))
        cooldown = max(30, int(hc.get("cooldown_sec", 180)))

        probe = self.executor.probe_health_targets(targets, timeout_sec=timeout_sec)
        failed = (not probe["any_reachable"]) if require_all_fail else (not probe["all_reachable"])

        should_recover = False
        fail_count = 0
        with self._lock:
            self.state["enabled"] = True
            self.state["fail_threshold"] = threshold
            self.state["last_probe"] = probe
            if failed:
                self.state["consecutive_failures"] += 1
                fail_count = self.state["consecutive_failures"]
                self.state["status"] = "degraded"
                if fail_count >= threshold and (time.time() - self._last_recovery_ts) >= cooldown:
                    should_recover = True
            else:
                self.state["consecutive_failures"] = 0
                self.state["status"] = "healthy"

        if failed:
            self.store.append_log(f"[健康检测] 探测失败 ({fail_count}/{threshold}): {targets}")
        if should_recover:
            self._trigger_recovery(hc, fail_count)

        return interval

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                wait_sec = self.tick()
            except Exception as exc:
                self.store.append_log(f"[健康检测] 看门狗循环异常: {exc}")
                wait_sec = 10
            self._stop_event.wait(timeout=wait_sec)


class AgentServer(socketserver.ThreadingUnixStreamServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: str,
        handler_cls,
        store: OVSConfigStore,
        executor: OVSExecutor,
        watchdog: HealthWatchdog,
        allowed_uids: Set[int],
        op_lock: Optional[threading.RLock] = None,
    ):
        self.store = store
        self.executor = executor
        self.watchdog = watchdog
        self.allowed_uids = allowed_uids
        self.op_lock = op_lock or threading.RLock()
        super().__init__(server_address, handler_cls)


class AgentRequestHandler(socketserver.StreamRequestHandler):
    def _check_peer_cred(self) -> Tuple[bool, int]:
        if not hasattr(socket, "SO_PEERCRED"):
            return True, -1
        try:
            cred = self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _pid, uid, _gid = struct.unpack("3i", cred)
            return (uid in self.server.allowed_uids), uid  # type: ignore[attr-defined]
        except OSError:
            return False, -1

    def handle(self) -> None:
        allowed, peer_uid = self._check_peer_cred()
        if not allowed:
            resp: Dict[str, Any] = {"ok": False, "error": f"拒绝连接：调用进程 UID ({peer_uid}) 不在允许白名单内"}
        else:
            try:
                raw = self.rfile.readline(2 * 1024 * 1024)
                if not raw:
                    return
                req = json.loads(raw.decode("utf-8"))
                resp = self.dispatch(req)
            except Exception as exc:
                resp = {"ok": False, "error": str(exc)}
        try:
            payload = (json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8")
            self.wfile.write(payload)
            self.wfile.flush()
        except OSError:
            pass

    def dispatch(self, req: Dict[str, Any]) -> Dict[str, Any]:
        action = req.get("action", "")
        params = req.get("params") or {}
        store: OVSConfigStore = self.server.store  # type: ignore[attr-defined]
        executor: OVSExecutor = self.server.executor  # type: ignore[attr-defined]
        watchdog: HealthWatchdog = self.server.watchdog  # type: ignore[attr-defined]
        op_lock: threading.RLock = self.server.op_lock  # type: ignore[attr-defined]

        if action == "ping":
            return {"ok": True, "uid": os.geteuid(), "mock": executor.mock, "version": APP_VERSION}

        if action == "topology":
            return {"ok": True, "data": executor.collect_live_topology()}

        if action == "get_config":
            return {"ok": True, "data": store.load()}

        if action == "save_config":
            with op_lock:
                saved = store.save(params.get("config"))
            return {"ok": True, "data": saved}

        if action == "set_exec_mode":
            new_mode = str(params.get("exec_mode", "auto")).strip()
            if new_mode not in ("auto", "spm_direct", "root_agent"):
                return {"ok": False, "error": f"无效的执行模式: {new_mode}"}
            with op_lock:
                cfg = store.load()
                cfg.setdefault("settings", {})["exec_mode"] = new_mode
                saved = store.save(cfg)
            return {"ok": True, "data": {"exec_mode": saved["settings"]["exec_mode"]}}

        if action == "plan":
            cfg = params.get("config") or store.load()
            return {"ok": True, "data": generate_plan(cfg)}

        if action == "apply":
            cfg = params.get("config")
            save_first = bool(params.get("save", True))
            dry_run = bool(params.get("dry_run", False))
            with op_lock:
                if cfg is not None:
                    if save_first and not dry_run:
                        # 应用新配置前，先将旧配置保存为 last-good-config.json 供健康检测自动回滚
                        prev_cfg = store.load()
                        store.save_last_good(prev_cfg)
                        cfg = store.save(cfg)
                else:
                    cfg = store.load()
                result = executor.apply_config(cfg, store=store, dry_run=dry_run)
            return {"ok": True, "data": result}

        if action == "delete_bridge":
            with op_lock:
                ok, msg = executor.delete_live_bridge(params.get("bridge", ""), store=store)
            return {"ok": ok, "message": msg, "data": {"message": msg}, "error": "" if ok else msg}

        if action == "delete_port":
            with op_lock:
                ok, msg = executor.delete_live_port(params.get("bridge", ""), params.get("port", ""), store=store)
            return {"ok": ok, "message": msg, "data": {"message": msg}, "error": "" if ok else msg}

        if action == "snapshot":
            with op_lock:
                topo = executor.collect_live_topology()
                merged = snapshot_live_to_config(topo, store.load())
                saved = store.save(merged)
            return {"ok": True, "data": saved}

        if action == "baseline_get":
            return {"ok": True, "data": store.load_baseline()}

        if action == "baseline_capture":
            with op_lock:
                base = executor.capture_baseline(store, force=True)
            if not base:
                return {"ok": False, "error": "OVS 未就绪，无法捕获基准快照"}
            return {"ok": True, "data": base}

        if action == "reset":
            mode = str(params.get("mode") or "baseline")
            with op_lock:
                res = executor.reset_network(store, mode=mode)
            return {"ok": True, "data": res}

        if action == "health_status":
            return {"ok": True, "data": watchdog.get_status()}

        if action == "health_probe":
            targets = params.get("targets")
            if targets:
                clean_targets = validate_health_targets(targets)
                timeout_sec = clamp_ping_timeout(params.get("ping_timeout_sec", 2))
                return {"ok": True, "data": executor.probe_health_targets(clean_targets, timeout_sec=timeout_sec)}
            return {"ok": True, "data": watchdog.run_once()}

        if action == "export_script":
            cfg = params.get("config") or store.load()
            return {"ok": True, "data": {"script": export_shell_script(cfg)}}

        if action == "logs":
            return {"ok": True, "data": {"logs": store.read_logs(clamp_max_lines(params.get("max_lines", 200)))}}

        return {"ok": False, "error": f"未知操作: {action}"}


def prepare_socket_path(sock_path: str) -> None:
    p = Path(sock_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p.parent, 0o755)
    except OSError:
        pass
    if p.exists():
        p.unlink()


def fix_socket_permissions(sock_path: str, group: str = "http") -> None:
    """
    DSM 7 下 3rdparty CGI 可能以 ovs_manager、http、system 或 Synology 等不同系统用户运行；
    因此 Socket 文件设置为 0666 保证合法 CGI 进程可发起连接，同时由内核级 SO_PEERCRED 严格校验调用方 UID 白名单。
    """
    if os.geteuid() == 0:
        uid = 0
        gid = -1
        try:
            uid = pwd.getpwnam("ovs_manager").pw_uid
        except KeyError:
            uid = 0
        if group:
            try:
                gid = grp.getgrnam(group).gr_gid
            except KeyError:
                gid = -1
        try:
            os.chown(sock_path, uid, gid)
        except OSError:
            pass
    try:
        os.chmod(sock_path, 0o666)
    except OSError:
        pass


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Synology DSM 7 OVS Privileged Agent v{APP_VERSION}")
    parser.add_argument("--socket", default=DEFAULT_SOCKET_PATH, help="Unix socket 路径")
    parser.add_argument("--group", default="http", help="Socket 所属用户组（默认 http）")
    parser.add_argument("--config", default=DEFAULT_CONFIG_PATH, help="持久化 JSON 配置文件路径")
    parser.add_argument("--log", default=DEFAULT_LOG_PATH, help="日志文件路径")
    parser.add_argument("--mock", action="store_true", help="启用 Mock 模式")
    parser.add_argument("--restore-boot", action="store_true", help="执行一次开机自动恢复后退出")
    parser.add_argument("--watchdog-grace", type=int, default=120, help="看门狗启动宽限期（秒，防止开机初期误触发恢复）")
    args = parser.parse_args()

    store = OVSConfigStore(config_path=args.config, log_path=args.log)
    executor = OVSExecutor(mock=args.mock)

    if args.restore_boot:
        res = executor.wait_and_restore(store)
        return 0 if res.get("ok") else 1

    # 首次运行自动捕获基准网络快照 baseline.json（不覆盖已有基准）
    executor.capture_baseline(store, force=False)

    op_lock = threading.RLock()
    watchdog = HealthWatchdog(
        store=store,
        executor=executor,
        op_lock=op_lock,
        startup_grace_sec=0 if args.mock else args.watchdog_grace,
    )
    watchdog.start()

    prepare_socket_path(args.socket)
    allowed_uids = build_allowed_uids()
    server = AgentServer(
        args.socket,
        AgentRequestHandler,
        store=store,
        executor=executor,
        watchdog=watchdog,
        allowed_uids=allowed_uids,
        op_lock=op_lock,
    )
    fix_socket_permissions(args.socket, group=args.group)

    shutdown_started = threading.Event()

    def _shutdown(_signum, _frame):
        if not shutdown_started.is_set():
            shutdown_started.set()
            watchdog.stop()
            threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    store.append_log(
        f"OVS Root Agent v{APP_VERSION} 已启动，监听 Socket: {args.socket} (允许 UID: {sorted(allowed_uids)}, 宽限期: {watchdog.startup_grace_sec}s)"
    )
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        watchdog.stop()
        server.server_close()
        if os.path.exists(args.socket):
            try:
                os.unlink(args.socket)
            except OSError:
                pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
