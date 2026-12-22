#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
Synology DSM 7 OVS Manager 原生 CGI REST API 网关 (v2.1.1)。
支持双提权模式：SimplePermissionManager (spm-exec) 直连 Root 或 Root Agent Unix Socket。
"""

import json
import os
import sys
from pathlib import Path
from urllib.parse import parse_qs

UI_DIR = Path(__file__).resolve().parent
BIN_DIR = UI_DIR.parent / "bin"
sys.path.insert(0, str(UI_DIR))
sys.path.insert(0, str(BIN_DIR))

from dsm_auth import verify_dsm_admin  # noqa: E402
from ovs_core import DEFAULT_CONFIG_PATH, DEFAULT_LOG_PATH, OVSConfigStore, clamp_max_lines  # noqa: E402
from ovs_webui import AgentBridge, DEFAULT_SOCKET_PATH  # noqa: E402


def respond(payload: dict, status: str = "200 OK") -> None:
    body = json.dumps(payload, ensure_ascii=False)
    sys.stdout.write(f"Status: {status}\r\n")
    sys.stdout.write("Content-Type: application/json; charset=utf-8\r\n")
    sys.stdout.write("Cache-Control: no-store\r\n\r\n")
    sys.stdout.write(body)


def main() -> None:
    try:
        _handle_request()
    except Exception as exc:
        respond({"ok": False, "error": f"服务器内部异常: {exc}"}, status="500 Internal Server Error")


def _handle_request() -> None:
    method = (os.environ.get("REQUEST_METHOD") or "GET").upper()
    ok, username, err = verify_dsm_admin(require_csrf=(method == "POST"))
    if not ok:
        status = "403 Forbidden" if username else "401 Unauthorized"
        respond({"ok": False, "error": err}, status=status)
        return

    qs = parse_qs(os.environ.get("QUERY_STRING", ""))
    action = (qs.get("action") or [""])[0].strip()

    config_path = os.environ.get("OVS_MANAGER_CONFIG", DEFAULT_CONFIG_PATH)
    log_path = os.environ.get("OVS_MANAGER_LOG", DEFAULT_LOG_PATH)
    sock_path = os.environ.get("OVS_MANAGER_SOCKET", DEFAULT_SOCKET_PATH)
    mock_mode = os.environ.get("OVS_MANAGER_MOCK", "").lower() in ("1", "true", "yes")

    store = OVSConfigStore(config_path=config_path, log_path=log_path)
    bridge = AgentBridge(socket_path=sock_path, store=store, mock=mock_mode)

    if method == "GET":
        if action == "status":
            st = bridge.get_status()
            st["dsm_user"] = username
            st["embedded_dsm"] = True
            respond({"ok": True, "data": st})
            return
        if action == "topology":
            respond(bridge.request("topology"))
            return
        if action == "config":
            respond(bridge.request("get_config"))
            return
        if action == "baseline":
            respond(bridge.request("baseline_get"))
            return
        if action == "health":
            respond(bridge.request("health_status"))
            return
        if action == "logs":
            max_lines = clamp_max_lines((qs.get("lines") or ["200"])[0])
            respond(bridge.request("logs", {"max_lines": max_lines}))
            return
        if action == "export-script":
            respond(bridge.request("export_script"))
            return
        respond({"ok": False, "error": f"未知 GET 操作: {action}"}, status="404 Not Found")
        return

    if method == "POST":
        try:
            length = int(os.environ.get("CONTENT_LENGTH") or 0)
            raw = sys.stdin.read(min(length, 4 * 1024 * 1024)) if length > 0 else "{}"
            body = json.loads(raw) if raw.strip() else {}
        except Exception as exc:
            respond({"ok": False, "error": f"JSON 解析失败: {exc}"}, status="400 Bad Request")
            return

        action_map = {
            "config": "save_config",
            "plan": "plan",
            "apply": "apply",
            "snapshot": "snapshot",
            "baseline-capture": "baseline_capture",
            "reset": "reset",
            "health-probe": "health_probe",
            "delete-bridge": "delete_bridge",
            "delete-port": "delete_port",
            "export-script": "export_script",
            "exec-mode": "set_exec_mode",
            "spm-setup": "spm_setup_persistence",
        }
        mapped = action_map.get(action)
        if not mapped:
            respond({"ok": False, "error": f"未知 POST 操作: {action}"}, status="404 Not Found")
            return

        res = bridge.request(mapped, body)
        respond(res, status="200 OK" if res.get("ok") else "400 Bad Request")
        return

    respond({"ok": False, "error": f"不支持的 HTTP 方法: {method}"}, status="405 Method Not Allowed")


if __name__ == "__main__":
    main()
