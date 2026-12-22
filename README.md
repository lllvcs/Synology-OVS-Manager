# Synology DSM 7 Open vSwitch (OVS) Manager (`ovs_manager` v2.1.1)

**English** | [简体中文](README_zh.md)

A **native Synology DSM 7.x desktop window** package for managing Open vSwitch (OVS), multi-NIC Layer-2 virtual switches, multi-gateway health failover, and reboot persistence — with **zero extra open TCP ports**, fully reusing DSM's native HTTPS/HTTP port, administrator authentication, and CSRF protection.

---

## Key Features

- **Dual Root Privilege Architecture (Switchable Anytime)**
  - **Option A — [SimplePermissionManager](https://github.com/XPEnology-Community/SimplePermissionManager) (Zero-SSH Direct Root)**:
    - Install and activate SimplePermissionManager, then approve `ovs_manager` under the **Package** tab;
    - Calls `/usr/local/bin/spm-exec` → `ovs_spm_exec.py` directly as `root`, **bypassing the background agent daemon**;
    - One-click boot persistence deployment inside the **Initial Setup** tab (`--restore-only` pure SPM mode, or full mode with 24/7 Watchdog Agent) — no SSH required.
  - **Option B — Traditional SSH / Task Scheduler (Root Agent Daemon)**:
    - No third-party permission manager required;
    - Run `sudo /var/packages/ovs_manager/target/bin/setup-root-agent.sh` once (via SSH or DSM Task Scheduler as `root`) to install the local Unix Socket Root Agent (with 24/7 health watchdog and 120s boot grace period) and `systemd` boot-restore service;
    - Supports `--restore-only` (stops/disables any previously installed Agent) and `--uninstall` (cleanly removes all `systemd` units, `rc.d` fallback script, and socket).
- **Multi-NIC Layer-2 Virtual Switch**:
  - Attach idle physical NICs (`eth1`, `eth2`, etc.) to your active management bridge (`ovs_eth0` / `ovs_bond0`) via a one-click wizard or custom rules;
  - Supports VLAN `access` / `trunk` / `native-untagged` / `native-tagged`, MTU, optional residual IP flushing, empty old bridge cleanup, and automatic reboot persistence.
- **Full OVS Topology & Configuration Management**:
  - Live topology inspection (with accurate Linux OVS `internal` interface state detection), internal VLAN interfaces with static IP/gateway, custom bridges & Fake Bridges (with STP convergence), inter-bridge Patch Links, and whitelisted post-boot custom commands (`ovs-vsctl` / `ovs-ofctl` / safe `ip` subcommands).
- **Deep Network Reset & Auto Baseline Snapshot**:
  - Automatically captures a clean `baseline.json` snapshot on first run;
  - Supports one-click reset by `baseline.json`, Synology default naming rules (`ethN ↔ ovs_ethN`), or `config_only` (preserves `health_check` & `exec_mode` preferences);
  - Strictly protects VM/container interfaces (`tap*`, `vnet*`, `veth*`, `fwbr*`, `fwln*`, `fwpr*`, `vif*`, `virbr*`, `docker*`, `ovs-system`) from accidental deletion or modification.
- **Multi-Gateway Health Watchdog & Auto-Rollback**:
  - Continuously pings configured gateways/IPs (with startup grace period and concurrency lock);
  - On persistent connectivity loss, resets to baseline and rolls back to `last-good-config.json` (or resets directly to baseline/naming rules) to prevent lockouts.
- **Native DSM Security & UI Experience**:
  - Zero extra open TCP ports; protected by DSM `authenticate.cgi` + `administrators` group enforcement + `X-SYNO-TOKEN` CSRF verification + kernel `SO_PEERCRED` UID validation;
  - Automatic & manual **English / Simplified Chinese** i18n and **Light / Dark / System** themes (configurable under **Initial Setup**), isolated CSS with zero DSM Package Center style pollution.

---

## Installation

1. Ensure Open vSwitch is enabled in DSM: **Control Panel → Network → Network Interface → Manage → Open vSwitch Settings**.
2. Download or build the `.spk` package (`dist/ovs_manager-2.1.1-noarch.spk`) and install it via **Package Center → Manual Install**.
3. Open **OVS Manager** from the DSM Main Menu, go to **Initial Setup**, and complete either **Option A (SimplePermissionManager)** or **Option B (SSH / Task Scheduler)**.

### CLI Options for `setup-root-agent.sh`

```bash
# Full setup: Boot restore service + Root Agent daemon (with 24/7 health watchdog)
sudo /var/packages/ovs_manager/target/bin/setup-root-agent.sh

# Pure SPM mode: Boot restore service only (stops & removes any old Root Agent)
sudo /var/packages/ovs_manager/target/bin/setup-root-agent.sh --restore-only

# Uninstall: Stop and remove all systemd units, rc.d fallback script, and socket
sudo /var/packages/ovs_manager/target/bin/setup-root-agent.sh --uninstall
```

---

## Build, Local Preview & Testing

### Build `.spk` Package (macOS & Linux)

```bash
./build_spk.sh
# Output: dist/ovs_manager-2.1.1-noarch.spk
```

### Local Mock Preview

```bash
python3 package/bin/ovs_webui.py --mock --port 18480
# Open http://127.0.0.1:18480
```

### Run Automated Tests

```bash
python3 -m unittest package/tests/test_ovs_manager.py -v
```
