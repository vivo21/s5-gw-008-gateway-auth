"""验收标准 2：X-User-Sig 被篡改时返回 401（接口测试）.

"篡改"覆盖多种改法：改签名一位、换 user_id、删签名、用别的密钥签、大小写变形。
签名算法期望值来自 openssl（见 oracle_vectors.py），不由实现自证。
"""

from __future__ import annotations

import pytest

from helpers import auth_headers
from gw_auth import sign_user_id
from oracle_vectors import (
    TEST_CRM_TOKEN,
    TEST_MINI_TOKEN,
    USER_ID,
    USER_ID_2,
    USER_ID_UNICODE,
    USER_SIG,
    USER_SIG_2,
    USER_SIG_UNICODE,
    USER_SIG_WRONG_SECRET,
)

ENDPOINT = "/api/v1/ai/ai.summary.generate"


def test_ac2_tampered_signature_returns_401(client):
    """AC2：签名最后一个十六进制字符被改动 → 401."""
    tampered = USER_SIG[:-1] + ("0" if USER_SIG[-1] != "0" else "1")
    assert tampered != USER_SIG
    resp = client.post(
        ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, tampered)
    )
    assert resp.status_code == 401, resp.text
    assert resp.json()["error"]["code"] == "GW_INVALID_USER_SIG"


def test_ac2_signature_for_other_user_returns_401(client):
    """AC2 变体：签名合法但对应另一个 user_id（身份替换攻击）→ 401."""
    resp = client.post(
        ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG_2)
    )
    assert resp.status_code == 401


def test_ac2_userid_swapped_signature_stale_returns_401(client):
    """AC2 变体：user_id 换成别人的、签名没跟着换 → 401."""
    resp = client.post(
        ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID_2, USER_SIG)
    )
    assert resp.status_code == 401


def test_ac2_signature_from_wrong_secret_returns_401(client):
    """AC2 变体：用错误密钥签出的合法格式签名 → 401."""
    resp = client.post(
        ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG_WRONG_SECRET)
    )
    assert resp.status_code == 401


def test_ac2_missing_signature_header_returns_401(client):
    """AC2 边界：只带 X-User-Id、不带 X-User-Sig → 401."""
    resp = client.post(
        ENDPOINT,
        headers={
            "Authorization": f"Bearer {TEST_CRM_TOKEN}",
            "X-User-Id": USER_ID,
        },
    )
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "GW_INVALID_USER_SIG"


def test_ac2_empty_signature_returns_401(client):
    """AC2 边界：X-User-Sig 为空串 → 401."""
    resp = client.post(
        ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, "")
    )
    assert resp.status_code == 401


def test_ac2_missing_userid_returns_401(client):
    """AC2 边界：签名有效但没有 X-User-Id（无法校验对象）→ 401."""
    resp = client.post(
        ENDPOINT,
        headers={
            "Authorization": f"Bearer {TEST_CRM_TOKEN}",
            "X-User-Sig": USER_SIG,
        },
    )
    assert resp.status_code == 401


@pytest.mark.parametrize(
    "bad_sig",
    ["not-hex", "z" * 64, USER_SIG[:63], USER_SIG + "0", "0" * 64],
    ids=["not-hex", "alpha", "too-short", "too-long", "all-zero"],
)
def test_ac2_malformed_signature_returns_401(client, bad_sig):
    """AC2 边界：格式非法的签名一律 401，绝不因为解析失败而放行."""
    resp = client.post(
        ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, bad_sig)
    )
    assert resp.status_code == 401


def test_ac2_uppercase_signature_accepted(client):
    """签名比较对大小写不敏感（hex 传输变形不应误杀真实请求）."""
    resp = client.post(
        ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG.upper())
    )
    assert resp.status_code == 200, resp.text


def test_signature_matches_openssl_vector():
    """实现算出的签名必须逐字符等于 openssl 产出（防算法写错）."""
    assert sign_user_id("gwtest-sig-secret-Mz3qLp", USER_ID) == USER_SIG
    assert sign_user_id("gwtest-sig-secret-Mz3qLp", USER_ID_2) == USER_SIG_2
    # 非 ASCII 用户 id：签名按 UTF-8 字节
    assert sign_user_id("gwtest-sig-secret-Mz3qLp", USER_ID_UNICODE) == USER_SIG_UNICODE
