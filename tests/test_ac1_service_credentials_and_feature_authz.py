"""验收标准 1：无凭证 401 / 凭证错误 401 / 越权调用 403（3 条接口测试）.

测试名里的 ac1_ 前缀标明对应关系，审核方可按名字直接定位。
"""

from __future__ import annotations

import pytest

from helpers import auth_headers
from oracle_vectors import (
    CRM_TOKEN_HASH,
    TEST_AUDIT_TOKEN,
    TEST_CRM_TOKEN,
    TEST_MINI_TOKEN,
    TEST_WRONG_TOKEN,
    USER_ID,
    USER_SIG,
)

ENDPOINT = "/api/v1/ai/ai.summary.generate"


def test_ac1_no_authorization_header_returns_401(client, log_lines):
    """AC1-a：完全不带 Authorization → 401."""
    resp = client.post(
        ENDPOINT, headers={"X-User-Id": USER_ID, "X-User-Sig": USER_SIG}
    )
    assert resp.status_code == 401, resp.text
    assert resp.json()["error"]["code"] == "GW_INVALID_CREDENTIAL"
    assert any("rejected" in line for line in log_lines)


def test_ac1_empty_bearer_token_returns_401(client):
    """AC1-a 边界：头存在但 token 为空串."""
    resp = client.post(
        ENDPOINT,
        headers=auth_headers("", USER_ID, USER_SIG),
    )
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "GW_INVALID_CREDENTIAL"


@pytest.mark.parametrize(
    "auth_value",
    [
        "Bearer",                       # 缺 token 段
        "Basic abcdef",                 # 不是 Bearer 方案
        "bearer",                       # 只有一段
        "Token  abc",                   # 错误前缀
        "Bearer   ",                    # token 为空白
        "",                             # 空头
    ],
    ids=["no-token", "wrong-scheme", "one-part", "token-prefix", "blank", "empty"],
)
def test_ac1_malformed_authorization_returns_401(client, auth_value):
    """AC1-a 边界：Authorization 各种畸形写法一律 401，不做宽容解析."""
    resp = client.post(
        ENDPOINT,
        headers={"Authorization": auth_value, "X-User-Id": USER_ID, "X-User-Sig": USER_SIG},
    )
    assert resp.status_code == 401, auth_value
    assert resp.json()["error"]["code"] == "GW_INVALID_CREDENTIAL"


def test_ac1_wrong_token_returns_401(client):
    """AC1-b：凭证不在 GW_SERVICE_TOKENS 里 → 401."""
    resp = client.post(
        ENDPOINT, headers=auth_headers(TEST_WRONG_TOKEN, USER_ID, USER_SIG)
    )
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "GW_INVALID_CREDENTIAL"


def test_ac1_raw_hash_as_token_returns_401(client):
    """AC1-b 边界：把存储摘要本身当凭证提交也必须 401.

    这是摘要方案的关键防线——数据库/环境变量泄露后，攻击者拿摘要重放应当无效
    （网关算的是 sha256(token)，sha256(hash) != hash）。
    """
    resp = client.post(
        ENDPOINT, headers=auth_headers(CRM_TOKEN_HASH, USER_ID, USER_SIG)
    )
    assert resp.status_code == 401


def test_ac1_valid_token_valid_feature_returns_200(client):
    """正向基准：合法凭证 + 已授权功能 → 200，且身份正确透传."""
    resp = client.post(ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["accepted"] is True
    assert body["caller_service"] == "crm-service"
    assert body["user_id"] == USER_ID


def test_ac1_unauthorized_feature_returns_403(client):
    """AC1-c：mini-program-service 只授权 ai.summary.generate，
    调用 ai.quota.read → 403 FEATURE_NOT_ALLOWED."""
    resp = client.post(
        "/api/v1/ai/ai.quota.read",
        headers=auth_headers(TEST_MINI_TOKEN, USER_ID, USER_SIG),
    )
    assert resp.status_code == 403, resp.text
    assert resp.json()["error"]["code"] == "FEATURE_NOT_ALLOWED"


def test_ac1_exclusive_route_feature_denied_returns_403(client):
    """AC1-c 变体：代码里显式声明功能码的专属路由同样 403."""
    resp = client.get(
        "/api/v1/quota/me", headers=auth_headers(TEST_MINI_TOKEN, USER_ID, USER_SIG)
    )
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "FEATURE_NOT_ALLOWED"


def test_ac1_service_with_empty_feature_list_always_403(client):
    """AC1-c 边界：audit-service 凭证有效但功能列表为空 → 任何功能 403."""
    resp = client.post(
        ENDPOINT,
        headers=auth_headers(TEST_AUDIT_TOKEN, USER_ID, USER_SIG),
    )
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "FEATURE_NOT_ALLOWED"


def test_ac1_unknown_feature_code_returns_403(client):
    """AC1-c 边界：功能码不在任何授权表里（拼错/未来功能）→ 403，不是 404."""
    resp = client.post(
        "/api/v1/ai/ai.does.not.exist",
        headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG),
    )
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "FEATURE_NOT_ALLOWED"


def test_credentials_are_case_sensitive(client):
    """凭证比较区分大小写：把 token 大写化 → 401（SHA-256 输入按字节）."""
    resp = client.post(
        ENDPOINT,
        headers=auth_headers(TEST_CRM_TOKEN.upper(), USER_ID, USER_SIG),
    )
    assert resp.status_code == 401
