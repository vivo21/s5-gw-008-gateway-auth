"""网关入口鉴权中间件（工单 S5-GW-008 核心交付物）.

判定顺序（README「判定顺序」一节文档化，测试逐条对应）：
  1. GW_KILL_SWITCH=true        → 503 GW_DISABLED（先于一切，事故止血）
  2. 配置非法/缺失              → 503 GW_CONFIG_INVALID（失败关闭）
  3. Authorization 凭证不通过   → 401 GW_INVALID_CREDENTIAL
  4. X-User-Id / X-User-Sig 不通过 → 401 GW_INVALID_USER_SIG
  5. 功能授权（路由依赖）       → 403 FEATURE_NOT_ALLOWED

熔断之所以排在配置校验之前：配置本身坏掉时，止血开关仍必须能停用 AI。

日志纪律：只记录 caller_service、feature_code、拒绝原因码；
凭证、凭证摘要、签名密钥、签名值一律不落日志。
"""

from __future__ import annotations

import logging

from starlette.types import ASGIApp, Receive, Scope, Send

from .config import GatewayConfigError, GatewaySettingsProvider, kill_switch_enabled
from .context import STATE_ATTR, GatewayContext
from .errors import error_response
from .signing import extract_bearer, lookup_service_by_token, verify_user_sig_any

logger = logging.getLogger("gw_auth")

# 内部路径前缀：健康检查/指标不需要服务凭证，白名单在这里显式列出
DEFAULT_EXEMPT_PATHS = frozenset({"/healthz", "/readyz", "/metrics"})


class GatewayAuthMiddleware:
    """ASGI 中间件（不依赖 BaseHTTPMiddleware，异常不会被它转成 500）."""

    def __init__(
        self,
        app: ASGIApp,
        settings_provider: GatewaySettingsProvider | None = None,
        exempt_paths: frozenset[str] = DEFAULT_EXEMPT_PATHS,
    ) -> None:
        self.app = app
        self.provider = settings_provider or GatewaySettingsProvider()
        self.exempt_paths = exempt_paths

    async def __call__(
        self, scope: Scope, receive: Receive, send: Send
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path in self.exempt_paths:
            await self.app(scope, receive, send)
            return

        environ = self.provider.environ

        # 1. 全局熔断：优先于配置合法性
        if kill_switch_enabled(environ):
            logger.warning("gateway kill switch engaged, rejecting call path=%s", path)
            await error_response(
                503, "GW_DISABLED", "AI gateway is disabled by GW_KILL_SWITCH"
            )(scope, receive, send)
            return

        # 2. 配置失败关闭
        try:
            settings = self.provider.get()
        except GatewayConfigError as exc:
            # exc 的文本按构造只含变量名/条目序号，不含配置值；
            # 这里仍只记录 exc，不回显任何环境变量内容
            logger.error("gateway config invalid: %s", exc)
            await error_response(
                503, "GW_CONFIG_INVALID", "gateway authentication is misconfigured"
            )(scope, receive, send)
            return

        # 3. 服务凭证（SHA-256 摘要常量时间匹配）
        headers = _header_map(scope)
        token = extract_bearer(headers.get("authorization"))
        if not token:
            logger.info("gateway rejected: missing bearer token path=%s", path)
            await error_response(
                401, "GW_INVALID_CREDENTIAL", "missing or malformed bearer token"
            )(scope, receive, send)
            return

        caller_service = lookup_service_by_token(token, settings.service_token_hashes)
        if caller_service is None:
            # 只记路径，不记凭证、不记摘要
            logger.info("gateway rejected: unknown service token path=%s", path)
            await error_response(
                401, "GW_INVALID_CREDENTIAL", "unknown service credential"
            )(scope, receive, send)
            return

        # 4. 终端用户身份透传（X-User-Id + X-User-Sig）
        user_id = headers.get("x-user-id", "").strip()
        user_sig = headers.get("x-user-sig", "").strip()
        if (
            not user_id
            or not user_sig
            or not verify_user_sig_any(
                settings.user_sig_secrets, user_id, user_sig
            )
        ):
            # 记录 caller_service 便于定位上游，绝不记录签名值
            logger.info(
                "gateway rejected: bad user signature caller=%s path=%s",
                caller_service,
                path,
            )
            await error_response(
                401, "GW_INVALID_USER_SIG", "missing or invalid X-User-Sig"
            )(scope, receive, send)
            return

        # 5. 挂上下文，功能授权由 require_feature 依赖完成
        ctx = GatewayContext(caller_service=caller_service, user_id=user_id)
        scope.setdefault("state", {})[STATE_ATTR] = ctx
        await self.app(scope, receive, send)


def _header_map(scope: Scope) -> dict[str, str]:
    """ASGI 头部 → 小写名 → 值.

    鉴权相关头只允许出现一次；出现重复（可能被代理改写）时返回 None 值，
    由调用方按缺失处理成 401——不做拼接猜测，失败关闭。
    """
    out: dict[str, str] = {}
    duplicates: set[str] = set()
    for raw_name, raw_value in scope.get("headers", []):
        name = raw_name.decode("latin-1").lower()
        if name in out:
            duplicates.add(name)
            continue
        out[name] = raw_value.decode("latin-1")
    for name in duplicates:
        out[name] = ""
    return out
