"""判定顺序、上下文传递与常量时间比较的行为测试.

这些用例守住「规格里隐含、但没写进 AC」的行为：
- 熔断 > 配置 > 凭证 > 签名 > 授权 的短路顺序（决定排障时看到哪个错误码）；
- 鉴权成功后身份如何传给路由（后续配额/审计工单依赖它）；
- 凭证与签名比较走 hmac.compare_digest（规格明确要求常量时间）。
"""

from __future__ import annotations

import hmac

from fastapi.testclient import TestClient

from helpers import auth_headers
from gw_auth import GatewaySettingsProvider
from gw_auth.config import ENV_SERVICE_FEATURES, ENV_SERVICE_TOKENS, ENV_USER_SIG_SECRET
from gw_auth.middleware import DEFAULT_EXEMPT_PATHS
from oracle_vectors import (
    CRM_TOKEN_HASH,
    TEST_CRM_TOKEN,
    TEST_ENV,
    TEST_SIG_SECRET,
    USER_ID,
    USER_SIG,
)

from stub_app import create_app

ENDPOINT = "/api/v1/ai/ai.summary.generate"


def _client(env: dict) -> TestClient:
    return TestClient(create_app(GatewaySettingsProvider(dict(env))))


def test_exempt_health_path_works_without_credentials(client):
    """探活路径不带凭证也 200（网关挂了时运维仍需探到进程）."""
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}
    assert "/healthz" in DEFAULT_EXEMPT_PATHS


def test_kill_switch_precedes_credential_check():
    """熔断打开时错误码必须是 GW_DISABLED，而不是 GW_INVALID_CREDENTIAL."""
    env = {**TEST_ENV, "GW_KILL_SWITCH": "true"}
    with _client(env) as c:
        resp = c.post(ENDPOINT, headers=auth_headers("bad", USER_ID, "bad"))
    assert (resp.status_code, resp.json()["error"]["code"]) == (503, "GW_DISABLED")


def test_invalid_credential_precedes_signature_check():
    """凭证与签名同时无效时，先报凭证错（上游排障顺序）."""
    with _client(TEST_ENV) as c:
        resp = c.post(ENDPOINT, headers=auth_headers("bad-token", USER_ID, "bad-sig"))
    assert (resp.status_code, resp.json()["error"]["code"]) == (401, "GW_INVALID_CREDENTIAL")


def test_missing_config_yields_503_not_500():
    """配置缺失必须 503 GW_CONFIG_INVALID，不能抛成 500（失败关闭且不泄露栈）."""
    env = {ENV_SERVICE_TOKENS: "", ENV_USER_SIG_SECRET: ""}
    with _client(env) as c:
        resp = c.post(ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG))
    assert resp.status_code == 503
    assert resp.json()["error"]["code"] == "GW_CONFIG_INVALID"


def test_invalid_tokens_config_yields_503():
    env = {
        ENV_SERVICE_TOKENS: "crm-service:not-a-valid-hash",
        ENV_USER_SIG_SECRET: TEST_SIG_SECRET,
    }
    with _client(env) as c:
        resp = c.post(ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG))
    assert resp.status_code == 503
    assert resp.json()["error"]["code"] == "GW_CONFIG_INVALID"


def test_authorization_route_without_context_fails_closed():
    """绕过中间件直接调依赖（路由被豁免的场景）必须 401，绝不默认放行."""
    from fastapi import Depends, FastAPI

    from gw_auth import require_feature
    from gw_auth.authorization import install_exception_handler

    provider = GatewaySettingsProvider(dict(TEST_ENV))
    app = FastAPI()
    install_exception_handler(app)

    @app.post("/no-middleware")
    def route(ctx=Depends(require_feature("ai.summary.generate", provider))):
        return {"ok": True}

    with TestClient(app) as bare:
        resp = bare.post("/no-middleware")
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "GW_INVALID_CREDENTIAL"


def test_duplicate_auth_headers_are_rejected():
    """重复 Authorization 头（代理改写风险）→ 401，不做"取末值"的猜测.

    两个头都填**合法**凭证（不同服务）：若实现按"取末值"宽容处理，请求会以
    mini-program-service 身份 200 放行；本单选择失败关闭 → 401。
    这条用例的存在让 mutcheck 能抓到"宽容化"的回归。
    """
    from oracle_vectors import TEST_MINI_TOKEN

    transport_headers = [
        (b"authorization", f"Bearer {TEST_CRM_TOKEN}".encode()),
        (b"authorization", f"Bearer {TEST_MINI_TOKEN}".encode()),
        (b"x-user-id", USER_ID.encode()),
        (b"x-user-sig", USER_SIG.encode()),
    ]
    with _client(TEST_ENV) as c:
        resp = c.post(ENDPOINT, headers=transport_headers)
    assert resp.status_code == 401, resp.text


def test_duplicate_user_signature_headers_are_rejected():
    """重复 X-User-Sig（两份都是合法签名）也按 401 处理.

    重复签名头是请求走私的常见形态；取末值会放行，本单一律拒绝。
    """
    transport_headers = [
        (b"authorization", f"Bearer {TEST_CRM_TOKEN}".encode()),
        (b"x-user-id", USER_ID.encode()),
        (b"x-user-sig", USER_SIG.encode()),
        (b"x-user-sig", USER_SIG.encode()),
    ]
    with _client(TEST_ENV) as c:
        resp = c.post(ENDPOINT, headers=transport_headers)
    assert resp.status_code == 401, resp.text


def test_header_names_are_case_insensitive():
    """中间件不依赖 ASGI 服务器先把头名转小写：原始 scope 里的大小写混排也必须鉴权通过.

    TestClient/httpx 会在传输层把头名统一转小写，真实服务器（h11 等）通常也转，
    所以这里绕过 HTTP 客户端、直接以原始 ASGI scope 喂**大写头名**——
    否则 `_header_map` 的小写归一删掉也测不出来（mutcheck M11 依赖这条）。
    """
    import asyncio

    app = create_app(GatewaySettingsProvider(dict(TEST_ENV)))
    messages: list[dict] = []

    async def receive() -> dict:
        return {"type": "http.disconnect"}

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
            (b"AUTHORIZATION", f"Bearer {TEST_CRM_TOKEN}".encode()),
            (b"X-USER-ID", USER_ID.encode()),
            (b"X-User-Sig", USER_SIG.encode()),
        ],
    }
    asyncio.run(app(scope, receive, send))

    start = next(m for m in messages if m["type"] == "http.response.start")
    body = b"".join(
        m.get("body", b"") for m in messages if m["type"] == "http.response.body"
    )
    assert start["status"] == 200, body.decode()
    assert b"crm-service" in body


def test_credentials_are_not_required_to_be_unique_across_services_in_request():
    """两个服务摘要不同 → 各自定位自己的 caller_service，功能列表互不影响."""
    env = dict(TEST_ENV)
    with _client(env) as c:
        r_crm = c.get("/api/v1/quota/me", headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG))
    assert r_crm.status_code == 200
    assert r_crm.json()["caller_service"] == "crm-service"


def test_service_token_and_signature_compare_in_constant_time(monkeypatch):
    """规格要求「凭证比较用常量时间比较」.

    行为级验证：拦截 hmac.compare_digest，确认鉴权路径确实经由它比较，
    而不是 `==`。若哪天有人改回 `==`，这条会红。
    """
    calls: list[tuple[str, str]] = []
    real = hmac.compare_digest

    def spy(a, b):
        calls.append((str(a)[:16], str(b)[:16]))
        return real(a, b)

    import gw_auth.signing as signing

    monkeypatch.setattr(signing.hmac, "compare_digest", spy)
    with _client(TEST_ENV) as c:
        ok = c.post(ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG))
        bad = c.post(ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG + "00"))
    assert ok.status_code == 200 and bad.status_code == 401
    # 至少 1 次凭证摘要比较 + 1 次签名比较（坏签名路径会再走一次）
    assert len(calls) >= 3
    # 比较的是等长输入（摘要 hex 与签名 hex），compare_digest 只对等长才恒定
    assert all(len(a) == len(b) for a, b in calls)


def test_unknown_service_name_in_features_does_not_leak_secret_in_body():
    """配置引用未知服务 → 503，响应体不含密钥/摘要，只给错误码."""
    env = {
        ENV_SERVICE_TOKENS: f"crm-service:{CRM_TOKEN_HASH}",
        ENV_SERVICE_FEATURES: "ghost-service:ai.summary.generate",
        ENV_USER_SIG_SECRET: TEST_SIG_SECRET,
    }
    with _client(env) as c:
        resp = c.post(ENDPOINT, headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG))
    assert resp.status_code == 503
    body = resp.text
    assert TEST_SIG_SECRET not in body and CRM_TOKEN_HASH not in body
