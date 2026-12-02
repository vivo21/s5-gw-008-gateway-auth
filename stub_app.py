"""接口桩：把鉴权中间件与授权依赖挂到一个最小 FastAPI 应用上.

工单「依赖」一栏写的是「无（可先用接口桩或 mock 先行）」——真正的网关路由来自
其他工单（模型调用、复核队列等），本单只负责入口鉴权。这个桩的作用：
1. 让 AC 的 4 条接口测试能在真实 HTTP 栈（httpx + ASGI）上跑，而不是只测函数；
2. 作为集成示范，告诉后续工单怎么挂中间件、怎么声明功能码。

对接点见 README「对接点」一节。
"""

from __future__ import annotations

from fastapi import Depends, FastAPI

from gw_auth import (
    GatewayAuthMiddleware,
    GatewaySettingsProvider,
    require_feature,
)
from gw_auth.authorization import install_exception_handler
from gw_auth.context import GatewayContext


def create_app(
    settings_provider: GatewaySettingsProvider | None = None,
) -> FastAPI:
    provider = settings_provider or GatewaySettingsProvider()
    app = FastAPI(title="AI Gateway (stub)")
    app.add_middleware(GatewayAuthMiddleware, settings_provider=provider)
    install_exception_handler(app)

    @app.get("/healthz")
    def healthz() -> dict:  # noqa: ARG001
        """豁免路径：不带凭证也必须 200（探活用）."""
        return {"status": "ok"}

    @app.post("/api/v1/ai/{feature_code}")
    def invoke(
        feature_code: str,
        ctx: GatewayContext = Depends(require_feature(None, provider)),
    ) -> dict:
        """统一入口示范：功能码来自路径，授权由依赖判定.

        桩实现只回显身份，不做任何模型调用——真实调用由后续工单接管。
        """
        return {
            "accepted": True,
            "feature_code": feature_code,
            "caller_service": ctx.caller_service,
            "user_id": ctx.user_id,
        }

    @app.get("/api/v1/quota/me")
    def quota(
        ctx: GatewayContext = Depends(require_feature("ai.quota.read", provider)),
    ) -> dict:
        """专属路由示范：功能码在代码里显式声明."""
        return {"caller_service": ctx.caller_service, "quota_remaining": 0}

    return app


# 手工联调入口：export 四个环境变量后 `uvicorn stub_app:app --port 8000`.
# 配置缺失不影响导入（provider 每次请求现读），所以这里直接构造是安全的。
app = create_app()
