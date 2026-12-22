#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
Synology DSM 7 桌面应用窗口入口 CGI。
所有页面访问均经过 DSM 原生 authenticate.cgi 管理员鉴权，零额外开放端口。
"""

import html
import sys
from pathlib import Path

UI_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(UI_DIR))

from dsm_auth import verify_dsm_admin  # noqa: E402


def main() -> None:
    ok, username, err = verify_dsm_admin(require_csrf=False)
    if not ok:
        status = "403 Forbidden" if username else "401 Unauthorized"
        sys.stdout.write(f"Status: {status}\r\n")
        sys.stdout.write("Content-Type: text/html; charset=utf-8\r\n")
        sys.stdout.write("Cache-Control: no-store\r\n\r\n")
        sys.stdout.write(
            "<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'><title>访问受限</title></head>"
            "<body style='font-family:sans-serif;padding:40px;color:#1d2939;background:#f3f6fa'>"
            "<div style='max-width:520px;margin:0 auto;background:#fff;padding:24px;border-radius:10px;border:1px solid #dce3ec'>"
            "<h2 style='margin-top:0;color:#b42318'>访问被拒绝</h2>"
            f"<p>{html.escape(str(err))}</p>"
            "<p style='color:#667085;font-size:13px'>请使用属于 administrators 组的管理员账号登录 Synology DSM 后，从 DSM 主菜单打开 OVS 管理器。</p>"
            "</div></body></html>"
        )
        return

    html_file = UI_DIR / "assets" / "index.html"
    content = html_file.read_text(encoding="utf-8")
    sys.stdout.write("Status: 200 OK\r\n")
    sys.stdout.write("Content-Type: text/html; charset=utf-8\r\n")
    sys.stdout.write("Cache-Control: no-store\r\n")
    sys.stdout.write("X-Frame-Options: SAMEORIGIN\r\n")
    sys.stdout.write("Content-Security-Policy: frame-ancestors 'self'\r\n\r\n")
    sys.stdout.write(content)


if __name__ == "__main__":
    main()
