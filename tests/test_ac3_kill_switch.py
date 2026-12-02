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


# ── 文件哨兵通道：touch 即生效，不需重启进程 ────────────────────────────────
# 环境变量在进程启动时固定，事故止血若只能靠改环境变量，就得走「改配置 + 滚动
# 重建」。哨兵文件每请求现查，运维一条 touch 就能停用 AI。
def test_ac3_sentinel_file_blocks_calls_without_restart(tmp_path):
    """AC3 补充：同一进程内创建哨兵文件 → 下一个请求立即 503 GW_DISABLED.

    这是「one-click shutdown」的实际语义：不重启、不重新加载配置。
    """
    sentinel = tmp_path / "gw-disabled"
    env = {**TEST_ENV, "GW_KILL_SWITCH_FILE": str(sentinel)}

    with _client_with(env) as client:
        # 哨兵尚未创建：正常放行
        ok = client.post(
            "/api/v1/ai/ai.summary.generate",
            headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG),
        )
        assert ok.status_code == 200, ok.text

        # 运维 touch 一下，进程没重启，下一个请求就必须被拦
        sentinel.write_text("", encoding="utf-8")
        blocked = client.post(
            "/api/v1/ai/ai.summary.generate",
            headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG),
        )
        assert blocked.status_code == 503, blocked.text
        assert blocked.json()["error"]["code"] == "GW_DISABLED"

        # rm 掉即恢复，同样不用重启
        sentinel.unlink()
        recovered = client.post(
            "/api/v1/ai/ai.summary.generate",
            headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG),
        )
        assert recovered.status_code == 200, recovered.text


def test_ac3_sentinel_file_blocks_even_broken_config(tmp_path):
    """哨兵熔断同样优先于配置合法性（止血不依赖配置健康）."""
    sentinel = tmp_path / "kill"
    sentinel.write_text("", encoding="utf-8")
    env = {
        "GW_KILL_SWITCH_FILE": str(sentinel),
        "GW_SERVICE_TOKENS": "this-is-not-valid",
    }
    with _client_with(env) as client:
        resp = client.post("/api/v1/ai/ai.summary.generate")
    assert resp.status_code == 503
    assert resp.json()["error"]["code"] == "GW_DISABLED"


def test_sentinel_file_parsing(tmp_path):
    """哨兵通路的取值边界：空路径 / 不存在的文件都不熔断."""
    missing = tmp_path / "nope"
    assert kill_switch_enabled({}) is False
    assert kill_switch_enabled({"GW_KILL_SWITCH_FILE": ""}) is False
    assert kill_switch_enabled({"GW_KILL_SWITCH_FILE": str(missing)}) is False
    missing.write_text("", encoding="utf-8")
    assert kill_switch_enabled({"GW_KILL_SWITCH_FILE": str(missing)}) is True
    # 环境变量与文件任一命中即熔断
    assert kill_switch_enabled({"GW_KILL_SWITCH": "true", "GW_KILL_SWITCH_FILE": ""}) is True
    # 环境变量明确关闭、但哨兵在：仍然熔断（文件是更强的事故信号）
    assert kill_switch_enabled({"GW_KILL_SWITCH": "false", "GW_KILL_SWITCH_FILE": str(missing)}) is True
