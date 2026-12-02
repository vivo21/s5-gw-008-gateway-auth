"""验收标准 3：GW_KILL_SWITCH=true 后任意功能调用返回 503，error.code = GW_DISABLED."""

from __future__ import annotations

import pytest

from helpers import auth_headers
from gw_auth import GatewaySettingsProvider
from gw_auth.config import kill_switch_enabled
from oracle_vectors import TEST_CRM_TOKEN, TEST_ENV, USER_ID, USER_SIG
from stub_app import create_app

ENDPOINTS = [
    "/api/v1/ai/ai.summary.generate",
    "/api/v1/ai/ai.quota.read",
    "/api/v1/ai/ai.anything.else",
]


def _client_with(env: dict):
    from fastapi.testclient import TestClient

    return TestClient(create_app(GatewaySettingsProvider(dict(env))))


@pytest.mark.parametrize("endpoint", ENDPOINTS)
def test_ac3_kill_switch_true_blocks_every_feature(endpoint):
    """AC3：开关打开后，任意功能（含合法凭证）都 503 + GW_DISABLED."""
    env = {**TEST_ENV, "GW_KILL_SWITCH": "true"}
    with _client_with(env) as client:
        resp = client.post(
            endpoint, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG)
        )
    assert resp.status_code == 503, resp.text
    assert resp.json()["error"]["code"] == "GW_DISABLED"


def test_ac3_kill_switch_on_without_valid_credentials_still_503():
    """AC3 语义：熔断优先于鉴权——事故止血时连凭证都不必先校验."""
    env = {**TEST_ENV, "GW_KILL_SWITCH": "true"}
    with _client_with(env) as client:
        resp = client.post("/api/v1/ai/ai.summary.generate")
    assert resp.status_code == 503
    assert resp.json()["error"]["code"] == "GW_DISABLED"


def test_ac3_kill_switch_works_even_with_broken_config():
    """AC3 韧性：配置非法但开关为 true 时仍然 503 GW_DISABLED（而不是 503 GW_CONFIG_INVALID）.

    熔断是止血手段，不能因为别处配置写错就失效。
    """
    env = {
        "GW_KILL_SWITCH": "true",
        "GW_SERVICE_TOKENS": "this-is-not-valid",
        # GW_USER_SIG_SECRET 故意缺失
    }
    with _client_with(env) as client:
        resp = client.post("/api/v1/ai/ai.summary.generate")
    assert resp.status_code == 503
    assert resp.json()["error"]["code"] == "GW_DISABLED"


def test_kill_switch_false_keeps_gateway_open():
    """开关为 false：鉴权照常，正向请求 200（证明开关不是永久拦截）."""
    env = {**TEST_ENV, "GW_KILL_SWITCH": "false"}
    with _client_with(env) as client:
        resp = client.post(
            "/api/v1/ai/ai.summary.generate",
            headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG),
        )
    assert resp.status_code == 200, resp.text


def test_kill_switch_unset_keeps_gateway_open():
    """开关未设置：默认关闭."""
    with _client_with(TEST_ENV) as client:
        resp = client.post(
            "/api/v1/ai/ai.summary.generate",
            headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG),
        )
    assert resp.status_code == 200, resp.text


@pytest.mark.parametrize(
    "value,expected",
    [
        ("true", True),
        ("TRUE", True),
        ("True", True),
        (" true ", True),
        ("1", True),
        ("false", False),
        ("0", False),
        ("", False),
        ("yes", False),      # 只有 true/1 算开，避免歧义取值
        ("disabled", False),
        ("tr", False),
    ],
)
def test_kill_switch_value_parsing(value, expected):
    """配置解析单元测试：开关取值的判定规则."""
    assert kill_switch_enabled({"GW_KILL_SWITCH": value}) is expected
