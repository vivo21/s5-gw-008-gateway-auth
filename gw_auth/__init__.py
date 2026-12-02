"""网关入口鉴权包（工单 S5-GW-008）.

对外只暴露中间件、配置提供者与授权依赖，内部实现细节不外泄。
"""

from .config import GatewayConfigError, GatewaySettings, GatewaySettingsProvider
from .context import GatewayContext
from .errors import error_payload, error_response
from .middleware import GatewayAuthMiddleware
from .authorization import require_feature
from .signing import (
    sha256_hex,
    sign_user_id,
    verify_service_token,
    verify_user_sig_any,
)

__all__ = [
    "GatewayAuthMiddleware",
    "GatewaySettingsProvider",
    "GatewaySettings",
    "GatewayConfigError",
    "GatewayContext",
    "error_payload",
    "error_response",
    "require_feature",
    "sha256_hex",
    "sign_user_id",
    "verify_service_token",
    "verify_user_sig_any",
]
