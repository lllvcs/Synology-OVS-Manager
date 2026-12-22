#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
Synology DSM 7 原生会话与管理员权限鉴权模块。

安全机制与 DSM 7 CSRF 兼容性：
1. DSM 7 默认启用 CSRF 防护后，/usr/syno/synoman/webman/modules/authenticate.cgi
   即便在 GET 请求下也要求携带 SynoToken，否则会返回空字符串；
2. 本模块优先读取请求中的 X-SYNO-TOKEN 请求头或 URL 中的 SynoToken 参数，并同步写入
   HTTP_X_SYNO_TOKEN 与 QUERY_STRING 后调用 authenticate.cgi；
3. 对于非变更类 GET 请求（如直接打开或刷新 index.cgi），若未携带 SynoToken，则使用当前
   Cookie 调用群晖官方 /usr/syno/synoman/webman/login.cgi 换取当前会话的 SynoToken 再校验；
4. 对于所有状态变更类 POST 请求，强制要求客户端显式携带 X-SYNO-TOKEN（不自动代查），防范 CSRF；
5. 严格校验已登录用户必须属于 `administrators` 管理员组。
"""

import grp
import json
import os
import subprocess
from typing import Dict, Optional, Tuple
from urllib.parse import parse_qsl, parse_qs, urlencode

AUTHENTICATE_CGI = "/usr/syno/synoman/webman/modules/authenticate.cgi"
LOGIN_CGI = "/usr/syno/synoman/webman/login.cgi"


def _is_in_admin_group(username: str) -> bool:
    if not username:
        return False
    if username == "root":
        return True
    try:
        admin_grp = grp.getgrnam("administrators")
        if username in admin_grp.gr_mem:
            return True
    except KeyError:
        pass
    try:
        proc = subprocess.run(
            ["id", "-Gn", username],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
            check=False,
        )
        if proc.returncode == 0:
            groups = proc.stdout.strip().split()
            return "administrators" in groups or "wheel" in groups
    except Exception:
        pass
    return False


def _extract_token(env: Dict[str, str]) -> str:
    token = (env.get("HTTP_X_SYNO_TOKEN") or "").strip()
    if token:
        return token
    qs = parse_qs(env.get("QUERY_STRING", ""))
    return (qs.get("SynoToken") or [""])[0].strip()


def _resolve_token_from_login_cgi(env: Dict[str, str]) -> str:
    """在 GET 请求缺少 SynoToken 时，凭当前 Cookie 调用 DSM login.cgi 获取有效会话的 SynoToken。"""
    if not os.path.exists(LOGIN_CGI):
        return ""
    try:
        call_env = env.copy()
        call_env["REQUEST_METHOD"] = "GET"
        call_env["QUERY_STRING"] = ""
        proc = subprocess.run(
            [LOGIN_CGI],
            env=call_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
            check=False,
        )
        out = proc.stdout or ""
        # CGI 输出包含 HTTP 头与空行，提取 JSON 正文
        if "\r\n\r\n" in out:
            body = out.split("\r\n\r\n", 1)[1]
        elif "\n\n" in out:
            body = out.split("\n\n", 1)[1]
        else:
            body = out
        data = json.loads(body.strip())
        if data.get("success") and data.get("SynoToken"):
            return str(data["SynoToken"]).strip()
    except Exception:
        pass
    return ""


def _run_authenticate_cgi(env: Dict[str, str], token: str) -> str:
    call_env = env.copy()
    if token:
        call_env["HTTP_X_SYNO_TOKEN"] = token
        qs_pairs = [(k, v) for k, v in parse_qsl(call_env.get("QUERY_STRING", ""), keep_blank_values=True) if k != "SynoToken"]
        qs_pairs.append(("SynoToken", token))
        call_env["QUERY_STRING"] = urlencode(qs_pairs)
    proc = subprocess.run(
        [AUTHENTICATE_CGI],
        env=call_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=5,
        check=False,
    )
    return (proc.stdout or "").strip()


def verify_dsm_admin(require_csrf: bool = False) -> Tuple[bool, Optional[str], str]:
    """
    校验当前 CGI 请求是否来自已登录的 DSM 管理员。
    返回: (是否通过, 用户名, 错误消息)
    """
    # 仅在非真实 DSM 环境（缺少 authenticate.cgi）或显式测试开关下允许测试用户注入，防止生产误用
    allow_test_auth = (not os.path.exists(AUTHENTICATE_CGI)) or (os.environ.get("OVS_MANAGER_ALLOW_TEST_AUTH") == "1")
    if allow_test_auth and os.environ.get("OVS_MANAGER_TEST_USER"):
        user = os.environ["OVS_MANAGER_TEST_USER"].strip()
        if require_csrf and not _extract_token(os.environ):
            return False, user, "缺少 X-SYNO-TOKEN（CSRF 校验失败）"
        return True, user, ""

    if not os.path.exists(AUTHENTICATE_CGI):
        return False, None, "未检测到 DSM 认证组件 authenticate.cgi，拒绝访问。"

    env = os.environ.copy()
    token = _extract_token(env)

    if require_csrf and not token:
        return False, None, "缺少 X-SYNO-TOKEN 请求头，请刷新 DSM 页面后重试。"

    # GET 请求若未带 SynoToken，先用当前 Cookie 通过 login.cgi 获取（兼容 DSM 7 强制 CSRF 校验）
    if not token and not require_csrf:
        token = _resolve_token_from_login_cgi(env)

    try:
        username = _run_authenticate_cgi(env, token)
        # 若携带的旧 token 失效但 GET Cookie 仍有效，尝试刷新一次 token
        if not username and not require_csrf:
            fresh_token = _resolve_token_from_login_cgi(env)
            if fresh_token and fresh_token != token:
                username = _run_authenticate_cgi(env, fresh_token)
    except Exception as exc:
        return False, None, f"DSM 身份验证调用异常: {exc}"

    if not username:
        return False, None, "未登录 DSM 或会话已过期，请重新登录 DSM。"

    if not _is_in_admin_group(username):
        return False, username, f"用户 '{username}' 不属于 administrators 管理员组，无权管理 OVS。"

    return True, username, ""
