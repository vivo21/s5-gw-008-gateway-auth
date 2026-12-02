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


def test_signature_agrees_with_openssl_for_many_random_ids():
    """差分交叉校验：对一批随机虚构 user_id，实现的签名必须等于 openssl 的签名.

    固定向量只能覆盖写死的几个输入；这条把「签名原文规则」与独立实现逐字节对齐，
    若有人改动签名原文（mutcheck M8 那种），这里会成批失败。
    openssl 不可用时跳过（不影响其余断言）。
    """
    import shutil
    import subprocess

    if shutil.which("openssl") is None:  # pragma: no cover
        pytest.skip("openssl not available")

    ids = [
        "u-0001",
        "u-7f3e91c2-4a5b-4c6d-8e9f-0a1b2c3d4e5f",
        "member-企业-0042",  # 含非 ASCII
        "u" * 200,           # 超长
        "",                  # 空 id（网关不会接受，但签名函数本身要一致）
    ]
    secret = "gwtest-sig-secret-Mz3qLp"
    for user in ids:
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-hmac", secret, "-hex"],
            input=user.encode("utf-8"),
            capture_output=True,
        )
        assert proc.returncode == 0, proc.stderr.decode()
        external = proc.stdout.decode().split("=")[-1].strip()
        assert sign_user_id(secret, user) == external, user


# 非 ASCII 签名回归：httpx 在构造请求时就拒绝非 ASCII 头值，所以这里绕过客户端，
# 直接向 ASGI 应用喂原始字节——真实服务器（h11）也是这样把字节交给应用层的。
@pytest.mark.parametrize(
    "raw_sig",
    [
        "签名中文".encode("utf-8"),      # UTF-8 中文
        "\U0001f600".encode("utf-8"),    # emoji
        b"aaaaaaaa\xe9",                 # latin-1 高位字节（非法 UTF-8）
        b"\x80\x81",                     # 裸高位字节
        b"a" * 64 + b"\xe9",             # 长度对但尾部非 ASCII
    ],
    ids=["utf8-chinese", "utf8-emoji", "latin1-high", "lone-high", "long-with-high"],
)
def test_ac2_non_ascii_signature_returns_401_not_500(raw_sig):
    """AC2 边界：签名里塞非 ASCII 字节必须 401，不能 500.

    背景（实测发现并修复的缺陷）：hmac.compare_digest 的 **str** 版本遇到含非 ASCII
    的字符串会抛 TypeError。签名来自请求头，任何客户端都能塞中文/emoji，那会把
    「签名被篡改」打成 500——既违反 AC2 的 401 要求，也让失败关闭退化成崩溃。
    实现改为 hex 形状门 + bytes 比较后，这条守住回归。
    """
    import asyncio

    app = _asgi_app()

    async def receive() -> dict:
        return {"type": "http.request", "body": b"", "more_body": False}

    messages: list[dict] = []

    async def send(message: dict) -> None:
        messages.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": ENDPOINT,
        "raw_path": ENDPOINT.encode(),
        "query_string": b"",
        "root_path": "",
        "client": ("127.0.0.1", 45678),
        "server": ("testserver", 80),
        "headers": [
            (b"authorization", f"Bearer {TEST_CRM_TOKEN}".encode()),
            (b"x-user-id", USER_ID.encode()),
            (b"x-user-sig", raw_sig),
        ],
    }
    asyncio.run(app(scope, receive, send))

    start = next(m for m in messages if m["type"] == "http.response.start")
    body = b"".join(
        m.get("body", b"") for m in messages if m["type"] == "http.response.body"
    )
    assert start["status"] == 401, body.decode("utf-8", "replace")
    assert b"GW_INVALID_USER_SIG" in body


def _asgi_app():
    from gw_auth import GatewaySettingsProvider
    from oracle_vectors import TEST_ENV
    from stub_app import create_app

    return create_app(GatewaySettingsProvider(dict(TEST_ENV)))
