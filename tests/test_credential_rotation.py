"""凭证轮换演练（README「凭证轮换步骤」的可复现证据）.

dual-secret 过渡窗口：先把新摘要并入配置（新旧并存），确认两把凭证都可用；
收口时移除旧摘要，旧凭证立即失效。整个过程网关不重启（provider 每次现读环境变量）。
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from helpers import auth_headers
from gw_auth import GatewaySettingsProvider
from gw_auth.config import ENV_SERVICE_TOKENS, ENV_USER_SIG_SECRET
from oracle_vectors import (
    AUDIT_TOKEN_HASH,
    CRM_ROTATED_TOKEN_HASH,
    CRM_TOKEN_HASH,
    MINI_TOKEN_HASH,
    TEST_CRM_ROTATED_TOKEN,
    TEST_CRM_TOKEN,
    TEST_ENV,
    TEST_MINI_TOKEN,
    TEST_SIG_SECRET,
    TEST_SIG_SECRET_ROTATED,
    USER_ID,
    USER_SIG,
    USER_SIG_ROTATED,
)
from stub_app import create_app

ENDPOINT = "/api/v1/ai/ai.summary.generate"

FULL_TOKENS = (
    f"crm-service:{CRM_TOKEN_HASH},"
    f"mini-program-service:{MINI_TOKEN_HASH},"
    f"audit-service:{AUDIT_TOKEN_HASH}"
)


def _client(env: dict) -> TestClient:
    return TestClient(create_app(GatewaySettingsProvider(dict(env))))


def test_rotation_window_accepts_both_tokens_then_old_retires():
    env = dict(TEST_ENV)

    # 第 1 步：轮换前，旧凭证 200，新凭证 401（尚未登记）
    with _client(env) as c:
        assert (
            c.post(ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG))
        ).status_code == 200
        assert (
            c.post(
                ENDPOINT,
                headers=auth_headers(TEST_CRM_ROTATED_TOKEN, USER_ID, USER_SIG),
            )
        ).status_code == 401

    # 第 2 步：并入新摘要（新旧并存）→ 两把凭证都 200，服务归属不变
    env[ENV_SERVICE_TOKENS] = (
        f"crm-service:{CRM_TOKEN_HASH},crm-service:{CRM_ROTATED_TOKEN_HASH},"
        f"mini-program-service:{MINI_TOKEN_HASH},"
        f"audit-service:{AUDIT_TOKEN_HASH}"
    )
    with _client(env) as c:
        r_new = c.post(
            ENDPOINT, headers=auth_headers(TEST_CRM_ROTATED_TOKEN, USER_ID, USER_SIG)
        )
        assert r_new.status_code == 200
        assert r_new.json()["caller_service"] == "crm-service"
        assert (
            c.post(ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG))
        ).status_code == 200

    # 第 4 步：收口，移除旧摘要 → 旧凭证 401，新凭证继续 200
    env[ENV_SERVICE_TOKENS] = (
        f"crm-service:{CRM_ROTATED_TOKEN_HASH},"
        f"mini-program-service:{MINI_TOKEN_HASH},"
        f"audit-service:{AUDIT_TOKEN_HASH}"
    )
    with _client(env) as c:
        assert (
            c.post(ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG))
        ).status_code == 401
        assert (
            c.post(
                ENDPOINT,
                headers=auth_headers(TEST_CRM_ROTATED_TOKEN, USER_ID, USER_SIG),
            )
        ).status_code == 200


def test_sig_secret_rotation_window_both_sigs_valid():
    """签名密钥轮换：逗号分隔并存期间，新旧密钥签出的签名都验得过；收口后旧签名 401."""
    env = dict(TEST_ENV)

    with _client(env) as c:
        assert (
            c.post(ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG_ROTATED))
        ).status_code == 401

    env[ENV_USER_SIG_SECRET] = f"{TEST_SIG_SECRET},{TEST_SIG_SECRET_ROTATED}"
    with _client(env) as c:
        assert (
            c.post(ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG))
        ).status_code == 200
        assert (
            c.post(ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG_ROTATED))
        ).status_code == 200

    env[ENV_USER_SIG_SECRET] = TEST_SIG_SECRET_ROTATED
    with _client(env) as c:
        assert (
            c.post(ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG))
        ).status_code == 401
        assert (
            c.post(ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG_ROTATED))
        ).status_code == 200
