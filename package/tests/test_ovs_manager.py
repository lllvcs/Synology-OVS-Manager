#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
自动化测试套件 (v2.0.0)：
1. OVS 核心校验、命令注入防护与健康检测参数校验
2. 多网口交换机模式（nic_bindings 物理网口迁移与幂等恢复）
3. 首次基准快照 + 按基准/规则深度重置（严格保护 tap* 等虚拟机接口）
4. 健康检测看门狗（连续探测失败自动回滚至 last-good / baseline）
5. DSM 原生 CGI (index.cgi / api.cgi) 管理员会话鉴权与 SynoToken CSRF 防护
6. Root 代理 Unix Socket 通信 + 首次自动捕获基准 + SIGTERM 秒级退出（无死锁）
7. 回归保护：禁止 ui/style.css 污染 DSM 套件中心样式
"""

import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

BIN_DIR = Path(__file__).resolve().parent.parent / "bin"
UI_DIR = Path(__file__).resolve().parent.parent / "ui"
sys.path.insert(0, str(BIN_DIR))

from ovs_agent import HealthWatchdog  # noqa: E402
from ovs_core import (  # noqa: E402
    OVSConfigStore,
    OVSExecutor,
    export_shell_script,
    generate_plan,
    is_vm_protected_port,
    snapshot_live_to_config,
    validate_config,
)
from ovs_webui import AgentBridge, OVSWebHandler, OVSWebServer  # noqa: E402


class TestOVSManagerV2(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.cfg_path = os.path.join(self.tmpdir.name, "ovs-config.json")
        self.log_path = os.path.join(self.tmpdir.name, "restore.log")
        self.store = OVSConfigStore(self.cfg_path, self.log_path)
        self.executor = OVSExecutor(mock=True)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_validation_blocks_injection_and_bad_targets(self):
        with self.assertRaises(ValueError):
            validate_config({"bridges": [{"name": "br0; rm -rf /", "enabled": True}]})

        with self.assertRaises(ValueError):
            validate_config({"custom_commands": [{"command": "bash -c 'echo pwned'", "enabled": True}]})

        # 绝对/相对自定义路径绕过防护
        with self.assertRaises(ValueError):
            validate_config({"custom_commands": [{"command": "/tmp/evil/ovs-vsctl show", "enabled": True}]})
        with self.assertRaises(ValueError):
            validate_config({"custom_commands": [{"command": "../ovs-vsctl show", "enabled": True}]})

        # 禁止高危 ip 子命令/参数
        with self.assertRaises(ValueError):
            validate_config({"custom_commands": [{"command": "ip netns exec ns1 /bin/sh", "enabled": True}]})
        with self.assertRaises(ValueError):
            validate_config({"custom_commands": [{"command": "ip -batch /etc/shadow", "enabled": True}]})

        # 可信系统路径允许并规范化
        trusted = validate_config(
            {
                "settings": {"wait_bridges": "ovs_eth0, ovs_bond0"},
                "custom_commands": [{"command": "/usr/sbin/ovs-vsctl show", "comment": "line1\nid\nwhoami", "enabled": True}],
            }
        )
        self.assertEqual(trusted["settings"]["wait_bridges"], ["ovs_eth0", "ovs_bond0"])
        self.assertEqual(trusted["custom_commands"][0]["command"], "ovs-vsctl show")
        self.assertNotIn("\n", trusted["custom_commands"][0]["comment"])

        # 导出脚本防注释换行注入
        script = export_shell_script(trusted)
        non_comment_lines = [ln.strip() for ln in script.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        self.assertNotIn("id", non_comment_lines)
        self.assertNotIn("whoami", non_comment_lines)

        # 未实现的 vlan-subif 类型应被拒绝
        with self.assertRaises(ValueError):
            validate_config({"ports": [{"bridge": "ovs_eth0", "name": "eth0.10", "type": "vlan-subif", "enabled": True}]})

        with self.assertRaises(ValueError):
            validate_config({"settings": {"health_check": {"enabled": True, "targets": ["192.168.1.1; reboot"]}}})

        with self.assertRaises(ValueError):
            validate_config({"nic_bindings": [{"nic": "tap100i0", "target_bridge": "ovs_eth0", "enabled": True}]})

    def test_vm_port_protection(self):
        self.assertTrue(is_vm_protected_port("tap100i0"))
        self.assertTrue(is_vm_protected_port("vnet0"))
        self.assertTrue(is_vm_protected_port("veth1234abcd"))
        self.assertTrue(is_vm_protected_port("virbr0"))
        self.assertTrue(is_vm_protected_port("docker0"))
        self.assertTrue(is_vm_protected_port("ovs-system"))
        self.assertFalse(is_vm_protected_port("eth1"))
        self.assertFalse(is_vm_protected_port("vlan100"))

        ok, msg = self.executor.delete_live_port("ovs_eth0", "tap100i0")
        self.assertFalse(ok)
        self.assertIn("虚拟机", msg)

        ok_br, msg_br = self.executor.delete_live_bridge("ovs_eth0")
        self.assertFalse(ok_br)
        self.assertIn("安全保护", msg_br)

    def test_multi_nic_switch_mode_and_idempotent_apply(self):
        cfg = {
            "settings": {"restore_on_boot": True, "wait_timeout_sec": 60, "wait_bridges": ["ovs_eth0"]},
            "nic_bindings": [
                {
                    "nic": "eth1",
                    "target_bridge": "ovs_eth0",
                    "vlan_mode": "",
                    "tag": None,
                    "trunks": [],
                    "flush_nic_ip": True,
                    "remove_old_empty_bridge": True,
                    "enabled": True,
                    "comment": "空闲网口1扩展主网络",
                },
                {
                    "nic": "eth2",
                    "target_bridge": "ovs_eth0",
                    "vlan_mode": "access",
                    "tag": 20,
                    "trunks": [],
                    "flush_nic_ip": True,
                    "remove_old_empty_bridge": False,
                    "enabled": True,
                    "comment": "空闲网口2接VLAN20设备",
                },
            ],
            "bridges": [{"name": "br_iot", "parent": "", "vlan": None, "stp_enable": True, "enabled": True}],
            "ports": [
                {
                    "bridge": "ovs_eth0",
                    "name": "vlan100",
                    "type": "internal",
                    "tag": 100,
                    "ip_cidr": "10.10.100.52/24",
                    "mtu": 1500,
                    "link_up": True,
                    "enabled": True,
                    "comment": "IoT VLAN",
                }
            ],
            "patch_links": [
                {
                    "bridge_a": "ovs_eth0",
                    "port_a": "patch-a",
                    "bridge_b": "br_iot",
                    "port_b": "patch-b",
                    "enabled": True,
                }
            ],
            "custom_commands": [
                {"command": "ovs-vsctl set port eth0 trunks=20,100", "enabled": True, "comment": "Trunk放行"}
            ],
        }
        plan = generate_plan(cfg)
        displays = [step["display"] for step in plan]
        self.assertTrue(any("--if-exists del-port eth1 -- --may-exist add-port ovs_eth0 eth1" in d for d in displays))
        self.assertTrue(any("--if-exists del-port eth2 -- --may-exist add-port ovs_eth0 eth2" in d for d in displays))

        saved = self.store.save(cfg)
        res = self.executor.apply_config(saved, store=self.store, dry_run=False)
        self.assertTrue(res["ok"])

        topo = self.executor.collect_live_topology()
        br_map = {b["name"]: b for b in topo["bridges"]}
        eth0_ports = {p["name"]: p for p in br_map["ovs_eth0"]["ports"]}
        self.assertIn("eth1", eth0_ports)
        self.assertIn("eth2", eth0_ports)
        self.assertEqual(eth0_ports["eth2"]["tag"], 20)
        self.assertIn("vlan100", eth0_ports)
        self.assertIn("10.10.100.52/24", eth0_ports["vlan100"]["ips"])
        self.assertIn("tap100i0", eth0_ports)  # 虚拟机接口始终保留
        self.assertIn("br_iot", br_map)
        # remove_old_empty_bridge=True 应实际清理空闲的 ovs_eth1，而 ovs_eth2 保留
        self.assertNotIn("ovs_eth1", br_map)
        self.assertIn("ovs_eth2", br_map)

        script = export_shell_script(saved)
        self.assertIn("#!/bin/bash", script)
        self.assertIn("add-port ovs_eth0 eth1", script)

    def test_baseline_capture_and_vm_safe_reset(self):
        # 1. 首次采集基准快照（应自动排除 tap100i0 虚拟机端口）
        baseline = self.executor.capture_baseline(self.store, force=True)
        self.assertIsNotNone(baseline)
        self.assertIn("captured_at", baseline)
        nic_base = {n["name"]: n["current_bridge"] for n in baseline["physical_nics"]}
        self.assertEqual(nic_base["eth1"], "ovs_eth1")
        eth0_base_ports = [p["name"] for b in baseline["bridges"] if b["name"] == "ovs_eth0" for p in b["ports"]]
        self.assertNotIn("tap100i0", eth0_base_ports)

        # 2. 改动物理网口归属并新增自定义网桥和端口
        cfg = {
            "settings": {"exec_mode": "spm_direct"},
            "nic_bindings": [
                {"nic": "eth1", "target_bridge": "ovs_eth0", "flush_nic_ip": True, "enabled": True},
                {"nic": "eth2", "target_bridge": "ovs_eth0", "flush_nic_ip": True, "enabled": True},
            ],
            "bridges": [{"name": "br_temp", "enabled": True}],
            "ports": [{"bridge": "ovs_eth0", "name": "vlan88", "type": "internal", "tag": 88, "enabled": True}],
        }
        saved = self.store.save(cfg)
        self.executor.apply_config(saved, store=self.store)

        topo_mid = self.executor.collect_live_topology()
        nic_map_mid = {n["name"]: n["current_bridge"] for n in topo_mid["physical_nics"]}
        self.assertEqual(nic_map_mid["eth1"], "ovs_eth0")
        self.assertEqual(nic_map_mid["eth2"], "ovs_eth0")

        # 3. 执行按基准快照深度重置（且保留 exec_mode 偏好）
        res = self.executor.reset_network(self.store, mode="baseline")
        self.assertEqual(res["mode"], "baseline")
        self.assertEqual(res["config"]["nic_bindings"], [])
        self.assertEqual(res["config"]["bridges"], [])
        self.assertEqual(res["config"]["settings"]["exec_mode"], "spm_direct")

        topo_after = self.executor.collect_live_topology()
        br_map = {b["name"]: b for b in topo_after["bridges"]}
        nic_map = {n["name"]: n["current_bridge"] for n in topo_after["physical_nics"]}
        self.assertEqual(nic_map["eth0"], "ovs_eth0")
        self.assertEqual(nic_map["eth1"], "ovs_eth1")
        self.assertEqual(nic_map["eth2"], "ovs_eth2")
        self.assertNotIn("br_temp", br_map)
        # 关键验证：虚拟机网卡 tap100i0 必须完整保留在 ovs_eth0 上
        eth0_port_names = [p["name"] for p in br_map["ovs_eth0"]["ports"]]
        self.assertIn("tap100i0", eth0_port_names)
        self.assertNotIn("vlan88", eth0_port_names)

        # 4. 再次改动后测试按群晖默认命名规则重置 (mode="rule")
        self.executor.apply_config(saved, store=self.store)
        res_rule = self.executor.reset_network(self.store, mode="rule")
        self.assertEqual(res_rule["mode"], "rule")
        topo_rule = self.executor.collect_live_topology()
        nic_rule = {n["name"]: n["current_bridge"] for n in topo_rule["physical_nics"]}
        self.assertEqual(nic_rule["eth1"], "ovs_eth1")
        self.assertEqual(nic_rule["eth2"], "ovs_eth2")
        br_rule = {b["name"]: b for b in topo_rule["bridges"]}
        self.assertIn("tap100i0", [p["name"] for p in br_rule["ovs_eth0"]["ports"]])

    def test_health_watchdog_auto_rollback(self):
        # 建立基准快照与 last-good 配置
        self.executor.capture_baseline(self.store, force=True)
        good_cfg = self.store.save({
            "settings": {
                "health_check": {
                    "enabled": True,
                    "targets": ["192.168.1.1", "223.5.5.5"],
                    "require_all_fail": True,
                    "interval_sec": 5,
                    "ping_timeout_sec": 1,
                    "fail_threshold": 2,
                    "action": "reset_baseline",
                    "cooldown_sec": 30,
                }
            }
        })
        self.store.save_last_good(good_cfg)

        # 模拟用户将 eth1 误改至 ovs_eth0
        bad_cfg = self.store.save({
            "nic_bindings": [{"nic": "eth1", "target_bridge": "ovs_eth0", "enabled": True}],
            "settings": {
                "health_check": {
                    "enabled": True,
                    "targets": ["192.168.1.1", "223.5.5.5"],
                    "require_all_fail": True,
                    "interval_sec": 5,
                    "ping_timeout_sec": 1,
                    "fail_threshold": 2,
                    "action": "reset_baseline",
                    "cooldown_sec": 30,
                }
            },
        })
        self.executor.apply_config(bad_cfg, store=self.store)

        # 注入全失败探针
        def always_fail(targets, timeout_sec=2):
            return {
                "checked_at": "2026-12-22T12:00:00",
                "any_reachable": False,
                "all_reachable": False,
                "results": [{"target": t, "reachable": False, "latency_ms": None} for t in targets],
            }

        self.executor.probe_health_targets = always_fail  # type: ignore[method-assign]
        wd = HealthWatchdog(self.store, self.executor)

        # 第 1 次失败：尚未达阈值 (2)，不触发恢复
        wd.tick()
        st1 = wd.get_status()
        self.assertEqual(st1["consecutive_failures"], 1)
        self.assertEqual(st1["last_recovery_action"], "")

        # 第 2 次失败：达到阈值，自动触发 reset_baseline 恢复
        wd.tick()
        st2 = wd.get_status()
        self.assertEqual(st2["last_recovery_action"], "reset_baseline")
        self.assertEqual(st2["consecutive_failures"], 0)
        self.assertIn("健康检测告警", self.store.read_logs())

        # 验证 eth1 已被看门狗恢复至 ovs_eth1，且 tap100i0 完好
        topo = self.executor.collect_live_topology()
        nic_map = {n["name"]: n["current_bridge"] for n in topo["physical_nics"]}
        self.assertEqual(nic_map["eth1"], "ovs_eth1")
        br_map = {b["name"]: b for b in topo["bridges"]}
        self.assertIn("tap100i0", [p["name"] for p in br_map["ovs_eth0"]["ports"]])

    def test_snapshot_and_boot_restore(self):
        cfg = self.store.save({
            "nic_bindings": [{"nic": "eth1", "target_bridge": "ovs_eth0", "enabled": True}],
            "ports": [{"bridge": "ovs_eth0", "name": "vlan40", "type": "internal", "tag": 40, "enabled": True}],
        })
        self.executor.apply_config(cfg, store=self.store)
        topo = self.executor.collect_live_topology()
        merged = snapshot_live_to_config(topo, self.store.load())
        self.assertIn("vlan40", [p["name"] for p in merged["ports"]])
        self.assertIn("eth1", [b["nic"] for b in merged["nic_bindings"]])
        self.store.save(merged)
        res = self.executor.wait_and_restore(self.store)
        self.assertTrue(res["ok"])
        self.assertIn("开机恢复启动", self.store.read_logs())

    def test_cgi_auth_csrf_and_v2_endpoints(self):
        base_env = {
            **os.environ,
            "OVS_MANAGER_CONFIG": self.cfg_path,
            "OVS_MANAGER_LOG": self.log_path,
            "OVS_MANAGER_MOCK": "1",
        }
        base_env.pop("OVS_MANAGER_TEST_USER", None)

        # 1. 未登录访问 index.cgi 返回 401
        p1 = subprocess.run(
            [sys.executable, str(UI_DIR / "index.cgi")],
            env=base_env,
            stdout=subprocess.PIPE,
            text=True,
            check=True,
        )
        self.assertIn("Status: 401 Unauthorized", p1.stdout)

        # 2. 已登录管理员访问 index.cgi 返回 200
        auth_env = {**base_env, "OVS_MANAGER_TEST_USER": "admin"}
        p2 = subprocess.run(
            [sys.executable, str(UI_DIR / "index.cgi")],
            env=auth_env,
            stdout=subprocess.PIPE,
            text=True,
            check=True,
        )
        self.assertIn("Status: 200 OK", p2.stdout)
        self.assertIn("X-Frame-Options: SAMEORIGIN", p2.stdout)
        self.assertIn("Open vSwitch 管理器", p2.stdout)

        # 3. POST api.cgi 缺少 X-SYNO-TOKEN 被 CSRF 拦截
        post_no_csrf = {
            **auth_env,
            "REQUEST_METHOD": "POST",
            "QUERY_STRING": "action=reset",
            "CONTENT_LENGTH": "19",
        }
        p3 = subprocess.run(
            [sys.executable, str(UI_DIR / "api.cgi")],
            input='{"mode":"baseline"}',
            env=post_no_csrf,
            stdout=subprocess.PIPE,
            text=True,
            check=True,
        )
        self.assertIn("Status: 403 Forbidden", p3.stdout)
        self.assertIn("CSRF", p3.stdout)

        # 4. GET api.cgi?action=health 正常返回
        get_health = {**auth_env, "REQUEST_METHOD": "GET", "QUERY_STRING": "action=health"}
        p4 = subprocess.run(
            [sys.executable, str(UI_DIR / "api.cgi")],
            env=get_health,
            stdout=subprocess.PIPE,
            text=True,
            check=True,
        )
        self.assertIn("Status: 200 OK", p4.stdout)
        body_health = json.loads(p4.stdout.split("\n\n", 1)[1])
        self.assertTrue(body_health["ok"])
        self.assertIn("targets", body_health["data"])

        # 5. POST api.cgi?action=baseline-capture 携带 X-SYNO-TOKEN 正常执行
        post_ok = {
            **auth_env,
            "REQUEST_METHOD": "POST",
            "QUERY_STRING": "action=baseline-capture",
            "CONTENT_LENGTH": "14",
            "HTTP_X_SYNO_TOKEN": "test_token_123",
        }
        p5 = subprocess.run(
            [sys.executable, str(UI_DIR / "api.cgi")],
            input='{"force":true}',
            env=post_ok,
            stdout=subprocess.PIPE,
            text=True,
            check=True,
        )
        self.assertIn("Status: 200 OK", p5.stdout)
        body_cap = json.loads(p5.stdout.split("\n\n", 1)[1])
        self.assertTrue(body_cap["ok"])
        self.assertIn("captured_at", body_cap["data"])

    def test_no_global_style_css(self):
        # 回归保护：严禁在 ui/ 根目录放置 style.css（会污染 DSM 套件中心全局样式）
        self.assertFalse((UI_DIR / "style.css").exists())
        self.assertTrue((UI_DIR / "assets" / "ovs_app.css").exists())

    def test_agent_unix_socket_auto_baseline_and_fast_sigterm(self):
        sock_path = os.path.join(self.tmpdir.name, "agent.sock")
        proc = subprocess.Popen(
            [
                sys.executable,
                str(BIN_DIR / "ovs_agent.py"),
                "--socket",
                sock_path,
                "--config",
                self.cfg_path,
                "--log",
                self.log_path,
                "--mock",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            for _ in range(30):
                if os.path.exists(sock_path):
                    break
                time.sleep(0.1)
            self.assertTrue(os.path.exists(sock_path))

            bridge = AgentBridge(socket_path=sock_path, store=self.store, mock=False)
            st = bridge.get_status()
            self.assertEqual(st["mode"], "root_agent")
            self.assertTrue(st["agent_connected"])

            # 首次启动代理时应已自动捕获 baseline.json
            bl = bridge.request("baseline_get")
            self.assertTrue(bl["ok"])
            self.assertIsNotNone(bl["data"])
            self.assertIn("captured_at", bl["data"])
            self.assertTrue(any(n["name"] == "eth0" for n in bl["data"]["physical_nics"]))

            # 探测健康目标
            hp = bridge.request("health_probe", {"targets": ["192.168.1.1"]})
            self.assertTrue(hp["ok"])
            self.assertTrue(hp["data"]["any_reachable"])

            # 验证 SIGTERM 秒级退出（无主线程死锁）
            t0 = time.time()
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=3.0)
            elapsed = time.time() - t0
            self.assertEqual(rc, 0)
            self.assertLess(elapsed, 2.5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def test_local_mock_preview_server(self):
        bridge = AgentBridge(socket_path="/nonexistent.sock", store=self.store, mock=True)
        server = OVSWebServer(("127.0.0.1", 0), OVSWebHandler, bridge=bridge, web_dir=UI_DIR)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status") as r:
                data = json.loads(r.read().decode("utf-8"))
                self.assertTrue(data["ok"])
                self.assertEqual(data["data"]["mode"], "mock")
        finally:
            server.shutdown()
            server.server_close()


    def test_spm_direct_root_bypasses_agent_and_mode_switch(self):
        # 模拟 SimplePermissionManager 的 spm-exec 可执行包装脚本（无 Agent Socket 运行）
        fake_spm = os.path.join(self.tmpdir.name, "fake-spm-exec")
        with open(fake_spm, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\nexec " + sys.executable + ' "$@" --mock\n')
        os.chmod(fake_spm, 0o755)

        bridge = AgentBridge(
            socket_path="/nonexistent/agent.sock",
            store=self.store,
            mock=False,
            spm_exec_path=fake_spm,
        )
        # 1. 自动模式下无 Agent 时自动走 spm_direct（绕过 Agent）
        st = bridge.get_status()
        self.assertEqual(st["mode"], "spm_direct")
        self.assertTrue(st["spm_installed"])
        self.assertTrue(st["spm_active"])
        self.assertTrue(st["spm_authorized"])
        self.assertFalse(st["agent_connected"])
        self.assertTrue(st["can_apply"])

        # 2. 直接通过 SPM 读取实时拓扑（无 Agent 守护进程）
        topo = bridge.request("topology")
        self.assertTrue(topo["ok"])
        self.assertTrue(topo["data"]["ovs_ready"])
        self.assertTrue(any(b["name"] == "ovs_eth0" for b in topo["data"]["bridges"]))

        # 3. 切换执行模式偏好为 spm_direct 并持久化
        sw = bridge.request("set_exec_mode", {"exec_mode": "spm_direct"})
        self.assertTrue(sw["ok"])
        self.assertEqual(sw["data"]["exec_mode"], "spm_direct")
        self.assertEqual(self.store.load()["settings"]["exec_mode"], "spm_direct")

        # 4. 通过 SPM 一键部署仅开机恢复服务（Mock 模式验证）
        dep = bridge.request("spm_setup_persistence", {"restore_only": True})
        self.assertTrue(dep["ok"])
        self.assertTrue(dep["data"]["restore_only"])

        # 5. 通过 SPM 删除实时网桥与实时端口（回归测试：不能因 store=store 抛 TypeError）
        del_syno = bridge.request("delete_bridge", {"bridge": "ovs_eth0"})
        self.assertFalse(del_syno["ok"])
        self.assertIn("安全保护", del_syno["error"])

        del_vm = bridge.request("delete_port", {"bridge": "ovs_eth0", "port": "tap100i0"})
        self.assertFalse(del_vm["ok"])
        self.assertIn("安全保护", del_vm["error"])

        # 6. auto 模式下 SPM 返回业务拒绝时不应 fallback 为「未授权」
        self.store.save({"settings": {"exec_mode": "auto"}})
        del_syno_auto = bridge.request("delete_bridge", {"bridge": "ovs_eth0"})
        self.assertFalse(del_syno_auto["ok"])
        self.assertIn("安全保护", del_syno_auto["error"])

        # 7. SPM apply 存在部分失败步骤时，外层 ok=True 且 data.ok=False（前端可展示明细）
        bad_apply = bridge.request(
            "apply",
            {
                "config": {
                    "ports": [{"bridge": "nonexistent_br", "name": "vlan99", "type": "internal", "enabled": True}]
                },
                "save": False,
                "dry_run": False,
            },
        )
        self.assertTrue(bad_apply["ok"])
        self.assertFalse(bad_apply["data"]["ok"])
        self.assertTrue(any(r["rc"] != 0 for r in bad_apply["data"]["results"]))

    def test_config_convergence_stp_and_vlan_clear(self):
        cfg1 = {
            "bridges": [{"name": "br_lab", "stp_enable": True, "enabled": True}],
            "ports": [
                {
                    "bridge": "br_lab",
                    "name": "vlan40",
                    "type": "internal",
                    "tag": 40,
                    "trunks": [10, 20],
                    "vlan_mode": "native-untagged",
                    "enabled": True,
                }
            ],
        }
        self.assertTrue(self.executor.apply_config(cfg1)["ok"])
        topo1 = self.executor.collect_live_topology()
        br1 = next(b for b in topo1["bridges"] if b["name"] == "br_lab")
        self.assertTrue(br1["stp_enable"])
        p1 = next(p for p in br1["ports"] if p["name"] == "vlan40")
        self.assertEqual(p1["tag"], 40)
        self.assertEqual(p1["trunks"], [10, 20])
        self.assertEqual(p1["vlan_mode"], "native-untagged")

        # 关闭 STP 并清空 VLAN 属性后再次应用，应收敛清零
        cfg2 = {
            "bridges": [{"name": "br_lab", "stp_enable": False, "enabled": True}],
            "ports": [{"bridge": "br_lab", "name": "vlan40", "type": "internal", "enabled": True}],
        }
        self.assertTrue(self.executor.apply_config(cfg2)["ok"])
        topo2 = self.executor.collect_live_topology()
        br2 = next(b for b in topo2["bridges"] if b["name"] == "br_lab")
        self.assertFalse(br2["stp_enable"])
        p2 = next(p for p in br2["ports"] if p["name"] == "vlan40")
        self.assertIsNone(p2["tag"])
        self.assertEqual(p2["trunks"], [])
        self.assertEqual(p2["vlan_mode"], "")

    def test_watchdog_rollback_last_undoes_bad_config_and_grace_period(self):
        self.executor.capture_baseline(self.store, force=True)
        # last_good 为空配置（无 nic_bindings）
        empty_good = self.store.save(
            {
                "settings": {
                    "health_check": {
                        "enabled": True,
                        "targets": ["192.168.1.1"],
                        "interval_sec": 5,
                        "fail_threshold": 2,
                        "action": "rollback_last",
                        "cooldown_sec": 30,
                    }
                }
            }
        )
        self.store.save_last_good(empty_good)

        # 应用错误配置：将 eth1 移走
        bad_cfg = self.store.save(
            {
                "nic_bindings": [{"nic": "eth1", "target_bridge": "ovs_eth0", "enabled": True}],
                "settings": empty_good["settings"],
            }
        )
        self.executor.apply_config(bad_cfg, store=self.store)

        def always_fail(targets, timeout_sec=2):
            return {"checked_at": "2026-12-22T12:00:00", "any_reachable": False, "all_reachable": False, "results": []}

        self.executor.probe_health_targets = always_fail  # type: ignore[method-assign]

        # 1. 启动宽限期内不应触发恢复
        wd_grace = HealthWatchdog(self.store, self.executor, startup_grace_sec=120)
        wd_grace.tick()
        self.assertEqual(wd_grace.get_status()["status"], "grace")
        self.assertEqual(wd_grace.get_status()["consecutive_failures"], 0)

        # 2. 无宽限期时连续 2 次失败应先复位基准再回滚 last_good，从而真正撤销 eth1 改动
        wd = HealthWatchdog(self.store, self.executor, startup_grace_sec=0)
        wd.tick()
        wd.tick()
        topo = self.executor.collect_live_topology()
        nic_map = {n["name"]: n["current_bridge"] for n in topo["physical_nics"]}
        self.assertEqual(nic_map["eth1"], "ovs_eth1")

    def test_real_ovs_json_and_linux_unknown_operstate_parsing(self):
        ex = OVSExecutor(mock=False)
        ip_json = json.dumps(
            [
                {
                    "ifname": "ovs_eth0",
                    "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
                    "operstate": "UNKNOWN",
                    "mtu": 1500,
                    "address": "00:11:32:aa:bb:01",
                    "addr_info": [{"family": "inet", "local": "192.168.1.10", "prefixlen": 24}],
                },
                {
                    "ifname": "vlan40",
                    "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
                    "operstate": "UNKNOWN",
                    "mtu": 1500,
                    "address": "fe:54:00:00:00:40",
                    "addr_info": [{"family": "inet", "local": "10.10.40.10", "prefixlen": 24}],
                },
                {
                    "ifname": "eth0",
                    "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
                    "operstate": "UP",
                    "mtu": 1500,
                    "address": "00:11:32:aa:bb:01",
                    "master": "ovs-system",
                    "addr_info": [],
                },
            ]
        )
        iface_json = json.dumps(
            {
                "headings": ["_uuid", "name", "type", "options", "mac_in_use"],
                "data": [
                    [["uuid", "i1"], "ovs_eth0", "internal", ["map", []], "00:11:32:aa:bb:01"],
                    [["uuid", "i2"], "eth0", "", ["map", []], "00:11:32:aa:bb:01"],
                    [["uuid", "i3"], "vlan40", "internal", ["map", []], "fe:54:00:00:00:40"],
                ],
            }
        )
        port_json = json.dumps(
            {
                "headings": ["_uuid", "name", "tag", "trunks", "vlan_mode", "interfaces"],
                "data": [
                    [["uuid", "p1"], "ovs_eth0", ["set", []], ["set", []], ["set", []], ["uuid", "i1"]],
                    [["uuid", "p2"], "eth0", ["set", []], ["set", []], ["set", []], ["uuid", "i2"]],
                    [["uuid", "p3"], "vlan40", 40, ["set", []], "access", ["uuid", "i3"]],
                ],
            }
        )
        br_json = json.dumps(
            {
                "headings": ["name", "ports", "fail_mode", "stp_enable"],
                "data": [
                    ["ovs_eth0", ["set", [["uuid", "p1"], ["uuid", "p2"], ["uuid", "p3"]]], "standalone", False]
                ],
            }
        )

        def fake_run_cmd(argv, timeout=15):
            if argv[:3] == ["ip", "-j", "addr"]:
                return 0, ip_json, ""
            if argv[:2] == ["ovs-vsctl", "--timeout=3"]:
                return 0, "ok", ""
            if argv[:2] == ["ovs-vsctl", "--version"]:
                return 0, "ovs-vsctl (Open vSwitch) 2.15.9", ""
            if argv[:2] == ["ovs-vsctl", "show"]:
                return 0, "Bridge ovs_eth0", ""
            if argv[-2:] == ["list", "Interface"]:
                return 0, iface_json, ""
            if argv[-2:] == ["list", "Port"]:
                return 0, port_json, ""
            if argv[-2:] == ["list", "Bridge"]:
                return 0, br_json, ""
            return 0, "", ""

        ex.run_cmd = fake_run_cmd  # type: ignore[method-assign]
        topo = ex.collect_live_topology()
        self.assertTrue(topo["ovs_ready"])
        ports = {p["name"]: p for p in topo["bridges"][0]["ports"]}
        # operstate=UNKNOWN 但 flags 含 UP 必须识别为 UP
        self.assertEqual(ports["ovs_eth0"]["state"], "UP")
        self.assertEqual(ports["vlan40"]["state"], "UP")
        self.assertEqual(ports["vlan40"]["tag"], 40)
        snap = snapshot_live_to_config(topo, self.store.load())
        vlan40 = next(p for p in snap["ports"] if p["name"] == "vlan40")
        self.assertTrue(vlan40["link_up"])

    def test_store_corrupt_backup_unique_backups_and_log_rotation(self):
        self.store.save({"bridges": [{"name": "br1", "enabled": True}]})
        self.store.save({"bridges": [{"name": "br2", "enabled": True}]})
        self.store.save({"bridges": [{"name": "br3", "enabled": True}]})
        backups = list(self.store.backup_dir.glob("ovs-config_*.json"))
        self.assertGreaterEqual(len(backups), 2)

        # 损坏配置文件时应保留 corrupt 副本并记录告警
        Path(self.cfg_path).write_text("{broken json", encoding="utf-8")
        loaded = self.store.load()
        self.assertEqual(loaded["bridges"], [])
        corrupts = list(self.store.backup_dir.glob("ovs-config_corrupt_*.json"))
        self.assertEqual(len(corrupts), 1)
        self.assertIn("解析失败", self.store.read_logs())

    def test_socket_timeout_does_not_fallback_to_spm(self):
        bridge = AgentBridge(socket_path="/tmp/fake.sock", store=self.store, mock=False, spm_exec_path="/nonexistent/spm")
        spm_called = {"n": 0}
        bridge._call_socket = lambda action, params=None, timeout=None: {"ok": False, "error": "Root Agent 执行超时"}  # type: ignore[method-assign]

        def track_spm(*_a, **_kw):
            spm_called["n"] += 1
            return {"ok": True, "data": {}}

        bridge._call_spm = track_spm  # type: ignore[method-assign]
        resp = bridge.request("apply", {"config": {}})
        self.assertFalse(resp["ok"])
        self.assertIn("超时", resp["error"])
        self.assertEqual(spm_called["n"], 0)

    def test_cgi_bad_lines_param_and_config_only_reset(self):
        self.executor.apply_config(
            self.store.save({"nic_bindings": [{"nic": "eth1", "target_bridge": "ovs_eth0", "enabled": True}]})
        )
        res = self.executor.reset_network(self.store, mode="config_only")
        self.assertEqual(res["actions"], [])
        # 实时拓扑不应被改动
        topo = self.executor.collect_live_topology()
        nic_map = {n["name"]: n["current_bridge"] for n in topo["physical_nics"]}
        self.assertEqual(nic_map["eth1"], "ovs_eth0")

        auth_env = {
            **os.environ,
            "OVS_MANAGER_CONFIG": self.cfg_path,
            "OVS_MANAGER_LOG": self.log_path,
            "OVS_MANAGER_MOCK": "1",
            "OVS_MANAGER_TEST_USER": "admin",
            "REQUEST_METHOD": "GET",
            "QUERY_STRING": "action=logs&lines=notanumber",
        }
        p = subprocess.run([sys.executable, str(UI_DIR / "api.cgi")], env=auth_env, stdout=subprocess.PIPE, text=True, check=True)
        self.assertIn("Status: 200 OK", p.stdout)
        body = json.loads(p.stdout.split("\n\n", 1)[1])
        self.assertTrue(body["ok"])

    def test_i18n_theme_and_new_tabs_present(self):
        html = (UI_DIR / "assets" / "index.html").read_text(encoding="utf-8")
        css = (UI_DIR / "assets" / "ovs_app.css").read_text(encoding="utf-8")
        i18n = (UI_DIR / "assets" / "i18n_theme.js").read_text(encoding="utf-8")

        self.assertIn('id="select-lang"', html)
        self.assertIn('id="select-theme"', html)
        setup_section = html.split('id="tab-setup"', 1)[1].split('</section>', 1)[0]
        self.assertIn('id="select-lang"', setup_section)
        self.assertIn('id="select-theme"', setup_section)
        self.assertIn('data-tab="setup"', html)
        self.assertIn('data-tab="about"', html)
        self.assertIn("SimplePermissionManager", html)
        self.assertIn('[data-theme="dark"]', css)
        self.assertIn("zh:", i18n)
        self.assertIn("en:", i18n)

if __name__ == "__main__":
    unittest.main(verbosity=2)
