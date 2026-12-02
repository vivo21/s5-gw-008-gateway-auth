"""功能授权依赖（403 FEATURE_NOT_ALLOWED）.

为什么放在路由依赖层而不是中间件：feature_code 是「这条路由提供哪个 AI 功能」，
只有路由自己知道。中间件负责「谁能进门」，依赖负责「进门后能做哪件事」，
两层各自可测，也便于后续工单给新路由挂功能码。

feature_code 来源（README 对接点）：
- 统一入口路由 POST /api/v1/ai/{feature_code}：由路径参数决定；
- 专属路由：require_feature("feature.code") 显式声明。
"""

from __future__ import annotations

import logging
from typing import Callable

from fastapi import Request

from .config import GatewayConfigError, GatewaySettingsProvider
from .context import STATE_ATTR, GatewayContext
from .errors import error_response

logger = logging.getLogger("gw_auth")


def _current_context(request: Request) -> GatewayContext | None:
    return getattr(request.state, STATE_ATTR, None)


def require_feature(
    feature_code: str | None = None,
    settings_provider: GatewaySettingsProvider | None = None,
) -> Callable[..., object]:
    """构造依赖：校验 caller_service 是否被授权调用该 feature_code.

    feature_code=None 时取路径参数 feature_code（统一入口路由用法）。
    """
    provider = settings_provider or GatewaySettingsProvider()

    def dependency(request: Request) -> GatewayContext:
        ctx = _current_context(request)
        if ctx is None:
            # 中间件未挂上下文（例如路由被豁免），失败关闭，不放行
            logger.error(
                "gateway authorization without authenticated context path=%s",
                request.url.path,
            )
            raise _AuthDenied(401, "GW_INVALID_CREDENTIAL", "not authenticated")

        code = feature_code or request.path_params.get("feature_code")
        if not code:
            raise _AuthDenied(400, "GW_FEATURE_MISSING", "feature_code is required")

        try:
            settings = provider.get()
        except GatewayConfigError as exc:
            logger.error("gateway config invalid: %s", exc)
            raise _AuthDenied(503, "GW_CONFIG_INVALID", "gateway is misconfigured")

        allowed = settings.service_features.get(ctx.caller_service, frozenset())
        if code not in allowed:
            # 记录谁被拒、拒在哪个功能码；无凭证信息
            logger.info(
                "feature denied caller=%s feature=%s user=%s",
                ctx.caller_service,
                code,
                ctx.user_id,
            )
            raise _AuthDenied(
                403, "FEATURE_NOT_ALLOWED", f"caller may not invoke {code}"
            )
        return ctx

    return dependency


class _AuthDenied(Exception):
    """依赖层的中断信号，由 app 注册的处理器转成统一错误体.

    用自定义异常而不是直接返回 JSONResponse：FastAPI 依赖必须返回值或抛异常，
    返回值会被当成依赖结果，不会短路成错误响应。
    """

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(code)
        self.status_code = status_code
        self.code = code
        self.message = message


def install_exception_handler(app) -> None:
    """把 _AuthDenied 注册到 app，保证 403/401/503 的错误体结构与中间件一致."""

    @app.exception_handler(_AuthDenied)
    async def _handle(request: Request, exc: _AuthDenied):  # noqa: ARG001
        return error_response(exc.status_code, exc.code, exc.message)
