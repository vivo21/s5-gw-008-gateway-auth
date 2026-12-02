"""配置解析单元测试（环境变量 → 内部结构，失败关闭）."""

from __future__ import annotations

import pytest

from gw_auth import sha256_hex
from gw_auth.config import (
    ENV_SERVICE_FEATURES,
    ENV_SERVICE_TOKENS,
    ENV_USER_SIG_SECRET,
    GatewayConfigError,
    GatewaySettingsProvider,
    load_settings,
    parse_service_features,
    parse_service_tokens,
)
from gw_auth.signing import verify_service_token
from oracle_vectors import (
    ABC_SHA256,
    AUDIT_TOKEN_HASH,
    CRM_TOKEN_HASH,
    MINI_TOKEN_HASH,
    TEST_CRM_TOKEN,
    TEST_ENV,
    TEST_MINI_TOKEN,
    TEST_SIG_SECRET,
    TEST_WRONG_TOKEN,
)


def test_sha256_hex_matches_public_vector():
    """公开校验向量（NIST 示例输入 "abc"），防摘要实现接错."""
    assert sha256_hex("abc") == ABC_SHA256
    assert sha256_hex("") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )


def test_service_token_verification_against_openssl_vector():
    """凭证校验直接对上 sha256sum 产出的摘要."""
    assert verify_service_token(TEST_CRM_TOKEN, CRM_TOKEN_HASH) is True
    assert verify_service_token(TEST_MINI_TOKEN, MINI_TOKEN_HASH) is True
    assert verify_service_token(TEST_WRONG_TOKEN, CRM_TOKEN_HASH) is False
    # 存储摘要本身当凭证重放必须 False
    assert verify_service_token(CRM_TOKEN_HASH, CRM_TOKEN_HASH) is False


def test_parse_service_tokens_ok():
    parsed = parse_service_tokens(f"crm-service:{CRM_TOKEN_HASH},mini-program-service:{MINI_TOKEN_HASH}")
    assert parsed == {"crm-service": CRM_TOKEN_HASH, "mini-program-service": MINI_TOKEN_HASH}


def test_parse_service_tokens_accepts_uppercase_hex_and_spaces():
    parsed = parse_service_tokens(f" crm-service : {CRM_TOKEN_HASH.upper()} ")
    assert parsed["crm-service"] == CRM_TOKEN_HASH  # 归一化成小写


@pytest.mark.parametrize(
    "raw",
    [
        "crm-service",                        # 缺 :
        f"{CRM_TOKEN_HASH}",                  # 只有摘要
        "Bad Name:" + CRM_TOKEN_HASH,         # 服务名非法（大写+空格）
        "9crm:" + CRM_TOKEN_HASH,             # 服务名以数字开头
        "crm-service:not-hex",                # 摘要非 hex
        "crm-service:" + CRM_TOKEN_HASH[:63],  # 摘要 63 位
        "crm-service:" + CRM_TOKEN_HASH + "ab",  # 摘要过长
    ],
    ids=["no-colon", "hash-only", "bad-name", "digit-start", "not-hex", "short", "long"],
)
def test_parse_service_tokens_rejects(raw):
    with pytest.raises(GatewayConfigError):
        parse_service_tokens(raw)


def test_parse_service_tokens_rejects_duplicate_service():
    with pytest.raises(GatewayConfigError):
        parse_service_tokens(f"crm-service:{CRM_TOKEN_HASH},crm-service:{MINI_TOKEN_HASH}")


def test_parse_service_tokens_rejects_shared_hash():
    """两个服务共用同一摘要：说明凭证没做隔离，配置错误，直接拒绝."""
    with pytest.raises(GatewayConfigError):
        parse_service_tokens(f"a-service:{CRM_TOKEN_HASH},b-service:{CRM_TOKEN_HASH}")


def test_parse_service_features_ok():
    parsed = parse_service_features("crm-service:ai.summary.generate|ai.quota.read")
    assert parsed == {"crm-service": frozenset({"ai.summary.generate", "ai.quota.read"})}


def test_parse_service_features_allows_empty_list():
    """空列表 = 该服务零授权（全部 403），是合法配置而非错误."""
    parsed = parse_service_features("audit-service:")
    assert parsed == {"audit-service": frozenset()}


def test_parse_service_features_rejects_bad_code():
    with pytest.raises(GatewayConfigError):
        parse_service_features("crm-service:AI.SUMMARY")  # 大写
    with pytest.raises(GatewayConfigError):
        parse_service_features("crm-service:ai summary")  # 空格


def test_load_settings_requires_tokens_and_secret():
    with pytest.raises(GatewayConfigError):
        load_settings({"GW_USER_SIG_SECRET": TEST_SIG_SECRET})
    with pytest.raises(GatewayConfigError):
        load_settings({ENV_SERVICE_TOKENS: f"svc:{CRM_TOKEN_HASH}"})


def test_load_settings_rejects_features_for_unknown_service():
    """授权表引用了没有凭证的服务名 → 配置写错，拒绝启动鉴权."""
    env = {
        ENV_SERVICE_TOKENS: f"crm-service:{CRM_TOKEN_HASH}",
        ENV_SERVICE_FEATURES: "crm-serivce:ai.summary.generate",  # 拼错服务名
        ENV_USER_SIG_SECRET: TEST_SIG_SECRET,
    }
    with pytest.raises(GatewayConfigError) as excinfo:
        load_settings(env)
    assert ENV_SERVICE_FEATURES in str(excinfo.value)


def test_load_settings_full_snapshot():
    settings = load_settings(TEST_ENV)
    assert set(settings.service_token_hashes) == {
        "crm-service",
        "mini-program-service",
        "audit-service",
    }
    assert "ai.quota.read" in settings.service_features["crm-service"]
    assert settings.service_features["audit-service"] == frozenset()
    assert settings.user_sig_secret == TEST_SIG_SECRET
    assert settings.kill_switch is False


def test_provider_reloads_when_env_changes():
    """配置缓存必须随环境变量变化失效——轮换凭证后不重启也要生效."""
    env = dict(TEST_ENV)
    provider = GatewaySettingsProvider(env)
    first = provider.get()
    assert provider.get() is first  # 未变化时用缓存

    # 轮换：crm 与 mini 互换凭证摘要（服务名不变，配置仍自洽）
    env[ENV_SERVICE_TOKENS] = (
        f"crm-service:{MINI_TOKEN_HASH},"
        f"mini-program-service:{CRM_TOKEN_HASH},"
        f"audit-service:{AUDIT_TOKEN_HASH}"
    )
    second = provider.get()
    assert second is not first
    assert second.service_token_hashes["crm-service"] == MINI_TOKEN_HASH
    # 轮换后旧 token 不再匹配、新 token 匹配
    assert verify_service_token(TEST_MINI_TOKEN, second.service_token_hashes["crm-service"])
    assert not verify_service_token(TEST_CRM_TOKEN, second.service_token_hashes["crm-service"])


def test_provider_reloads_when_secret_changes():
    """签名密钥轮换同样要让缓存失效."""
    env = dict(TEST_ENV)
    provider = GatewaySettingsProvider(env)
    first = provider.get()
    env[ENV_USER_SIG_SECRET] = "rotated-secret-Qw7eRt"
    second = provider.get()
    assert second is not first
    assert second.user_sig_secret == "rotated-secret-Qw7eRt"


def test_provider_recovers_after_config_becomes_valid():
    """配置由非法改回合法后，provider 必须恢复可用（不能永久毒化）."""
    env = {ENV_SERVICE_TOKENS: "", ENV_USER_SIG_SECRET: TEST_SIG_SECRET}
    provider = GatewaySettingsProvider(env)
    with pytest.raises(GatewayConfigError):
        provider.get()
    env[ENV_SERVICE_TOKENS] = f"crm-service:{CRM_TOKEN_HASH}"
    assert provider.get().service_token_hashes["crm-service"] == CRM_TOKEN_HASH
