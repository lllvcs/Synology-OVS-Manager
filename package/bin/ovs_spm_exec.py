#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
Synology DSM 7 OVS Manager - SimplePermissionManager (spm-exec) 直连 Root 执行入口 (v2.1.1)
通过 /usr/local/bin/spm-exec 直接以 root 权限执行 OVS 读写、重置、基准快照、健康探测
及开机持久化服务部署，无需依赖后台 ovs-manager-agent.service。
"""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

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
    validate_config,
    validate_health_targets,
)


def handle_action(action: str, params: Dict[str, Any], store: OVSConfigStore, executor: OVSExecutor) -> Dict[str, Any]:
    if action == "ping":
        return {
            "ok": True,
            "data": {
                "status": "ok",
                "mode": "spm_direct",
                "euid": os.geteuid(),
                "pid": os.getpid(),
                "mock": executor.mock,
                "version": APP_VERSION,
            },
        }

    # 首次以 root 运行时自动采集系统干净基准快照（不覆盖已有 baseline.json）
    if store.load_baseline() is None:
        try:
            executor.capture_baseline(store, force=False)
        except Exception:
            pass

    if action == "topology":
        return {"ok": True, "data": executor.collect_live_topology()}

    if action == "get_config":
        return {"ok": True, "data": store.load()}

    if action == "save_config":
        saved = store.save(params.get("config"))
        return {"ok": True, "data": saved}

    if action == "set_exec_mode":
        new_mode = str(params.get("exec_mode", "auto")).strip()
        if new_mode not in ("auto", "spm_direct", "root_agent"):
            return {"ok": False, "error": f"无效的执行模式: {new_mode}"}
        cfg = store.load()
        cfg.setdefault("settings", {})["exec_mode"] = new_mode
        saved = store.save(cfg)
        return {"ok": True, "data": {"exec_mode": saved["settings"]["exec_mode"]}}

    if action == "plan":
        cfg = params.get("config") or store.load()
        return {"ok": True, "data": generate_plan(cfg)}

    if action == "apply":
        cfg = params.get("config")
        dry_run = bool(params.get("dry_run", False))
        save_first = bool(params.get("save", True))
        if cfg is not None:
            if save_first and not dry_run:
                try:
                    prev = store.load()
                    if prev:
                        store.save_last_good(prev)
                except Exception:
                    pass
                cfg = store.save(cfg)
            else:
                cfg = validate_config(cfg)
        else:
            cfg = store.load()
            if not dry_run:
                try:
                    store.save_last_good(cfg)
                except Exception:
                    pass
        result = executor.apply_config(cfg, store=store, dry_run=dry_run)
        # 外层统一返回 ok=True（与 Root Agent 一致），由前端通过 data.ok 与 data.results 展示每步执行明细
        return {"ok": True, "data": result}

    if action == "snapshot":
        topo = executor.collect_live_topology()
        if not topo.get("ovs_ready"):
            return {"ok": False, "error": "OVS 未运行，无法导入当前快照"}
        merged = snapshot_live_to_config(topo, store.load())
        saved = store.save(merged)
        store.append_log("已从系统实时 OVS 状态导入快照配置 (via SPM Direct)")
        return {"ok": True, "data": saved}

    if action == "baseline_get":
        return {"ok": True, "data": store.load_baseline()}

    if action == "baseline_capture":
        force = bool(params.get("force", True))
        base = executor.capture_baseline(store, force=force)
        if not base:
            return {"ok": False, "error": "OVS 未就绪，无法捕获基准快照"}
        return {"ok": True, "data": base}

    if action == "reset":
        mode = str(params.get("mode", "baseline")).strip()
        if mode not in ("baseline", "rule", "config_only"):
            mode = "baseline"
        res = executor.reset_network(store, mode=mode)
        return {"ok": True, "data": res}

    if action == "health_status":
        cfg = store.load()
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
                "last_probe": None,
                "last_recovery_at": "",
                "last_recovery_action": "",
                "last_recovery_reason": "",
                "status": "spm_on_demand" if hc.get("enabled") else "disabled",
                "note": "SPM 直连模式支持手动即时探测；如需 24 小时后台周期巡检与自动回滚，可在「初次安装设置」中一键启用后台看门狗服务。",
            },
        }

    if action == "health_probe":
        cfg = store.load()
        hc = (cfg.get("settings") or {}).get("health_check") or {}
        targets = validate_health_targets(params.get("targets") or hc.get("targets") or [])
        timeout_sec = clamp_ping_timeout(params.get("ping_timeout_sec") or hc.get("ping_timeout_sec", 2))
        if not targets:
            return {"ok": False, "error": "请先配置至少一个网关或检测 IP"}
        probe = executor.probe_health_targets(targets, timeout_sec=timeout_sec)
        return {"ok": True, "data": probe}

    if action == "delete_bridge":
        ok, msg = executor.delete_live_bridge(params.get("bridge", ""), store=store)
        return {"ok": ok, "message": msg, "data": {"message": msg}, "error": "" if ok else msg}

    if action == "delete_port":
        ok, msg = executor.delete_live_port(params.get("bridge", ""), params.get("port", ""), store=store)
        return {"ok": ok, "message": msg, "data": {"message": msg}, "error": "" if ok else msg}

    if action == "export_script":
        cfg = params.get("config") or store.load()
        return {"ok": True, "data": {"script": export_shell_script(cfg)}}

    if action == "logs":
        max_lines = clamp_max_lines(params.get("max_lines", 200))
        return {"ok": True, "data": {"logs": store.read_logs(max_lines=max_lines)}}

    if action == "cleanup_services":
        setup_script = str(SCRIPT_DIR / "setup-root-agent.sh")
        if executor.mock:
            return {"ok": True, "data": {"message": "[Mock] 已清理系统服务"}}
        if os.geteuid() != 0:
            return {"ok": False, "error": "当前进程非 root (euid != 0)"}
        proc = subprocess.run(["/bin/bash", setup_script, "--uninstall"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
        if proc.returncode != 0:
            return {"ok": False, "error": f"清理失败 (code={proc.returncode}): {proc.stdout.strip()}"}
        return {"ok": True, "data": {"message": "已清理后台服务与开机脚本", "output": proc.stdout.strip()}}

    if action == "setup_persistence":
        restore_only = bool(params.get("restore_only", True))
        setup_script = str(SCRIPT_DIR / "setup-root-agent.sh")
        if executor.mock:
            mode_label = "仅开机恢复服务" if restore_only else "完整 Root Agent + 开机恢复服务"
            store.append_log(f"[Mock SPM] 模拟部署{mode_label}完成")
            return {
                "ok": True,
                "data": {
                    "message": f"[Mock] 已通过 SPM 完成部署（{mode_label}）",
                    "output": f"Mock executed: {setup_script} {'--restore-only' if restore_only else ''}".strip(),
                    "restore_only": restore_only,
                },
            }
        if os.geteuid() != 0:
            return {"ok": False, "error": "当前进程非 root (euid != 0)，请先在权限管理器 (SimplePermissionManager) 中勾选授权 ovs_manager。"}
        cmd = ["/bin/bash", setup_script]
        if restore_only:
            cmd.append("--restore-only")
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
        if proc.returncode != 0:
            return {"ok": False, "error": f"执行失败 (code={proc.returncode}): {proc.stdout.strip()}"}
        store.append_log(f"已通过 SimplePermissionManager 完成服务部署 (restore_only={restore_only})")
        return {
            "ok": True,
            "data": {
                "message": "服务部署成功！",
                "output": proc.stdout.strip(),
                "restore_only": restore_only,
            },
        }

    return {"ok": False, "error": f"未知操作: {action}"}


def main() -> None:
    parser = argparse.ArgumentParser(description="OVS Manager SPM Direct Root Executor")
    parser.add_argument("--config", default=os.environ.get("OVS_MANAGER_CONFIG", DEFAULT_CONFIG_PATH))
    parser.add_argument("--log", default=os.environ.get("OVS_MANAGER_LOG", DEFAULT_LOG_PATH))
    parser.add_argument("--mock", action="store_true", default=os.environ.get("OVS_MANAGER_MOCK", "").lower() in ("1", "true", "yes"))
    args = parser.parse_args()

    try:
        raw = sys.stdin.read()
        req = json.loads(raw) if raw.strip() else {}
        action = str(req.get("action") or "").strip()
        params = req.get("params") or {}
        store = OVSConfigStore(args.config, args.log)
        executor = OVSExecutor(mock=args.mock)
        resp = handle_action(action, params, store, executor)
    except Exception as exc:
        resp = {"ok": False, "error": str(exc)}

    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    main()
