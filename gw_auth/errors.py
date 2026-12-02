"""统一错误体结构.

验收标准第 3 条要求响应体里出现 error.code（如 GW_DISABLED），
全链路（中间件与路由依赖）共用同一个构造器，避免两处结构漂移。
"""

from __future__ import annotations

from starlette.responses import JSONResponse


def error_payload(code: str, message: str) -> dict:
    """构造 {"error": {"code": ..., "message": ...}} 结构."""
    return {"error": {"code": code, "message": message}}


def error_response(status_code: int, code: str, message: str) -> JSONResponse:
    """构造带统一错误体的 JSON 响应."""
    return JSONResponse(status_code=status_code, content=error_payload(code, message))
