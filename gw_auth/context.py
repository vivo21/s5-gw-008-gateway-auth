"""鉴权成功后的请求上下文.

中间件把 caller_service / user_id 挂到 request.state.gateway，
供路由与后续配额、审计工单消费（本单只负责给出可信身份）。
"""

from __future__ import annotations

from dataclasses import dataclass

STATE_ATTR = "gateway"


@dataclass(frozen=True)
class GatewayContext:
    caller_service: str
    user_id: str
