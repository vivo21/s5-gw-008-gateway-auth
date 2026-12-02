"""凭证摘要匹配与 X-User-Sig 签名.

两处比较都用 hmac.compare_digest（常量时间），杜绝按字节数错的时序侧信道。
签名原文规格未定义处，本单定为 HMAC-SHA256(secret, user_id) 的小写 hex，
README「对接点」一节写明，上游按此生成。
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Mapping


def sha256_hex(text: str) -> str:
    """服务凭证的 SHA-256（UTF-8 输入，小写 hex）.

    这是「凭证 → 存储哈希」的推导函数：运维用它在部署前算出
    GW_SERVICE_TOKENS 里该填的摘要，测试与轮换文档也用它。
    """
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def verify_service_token(token: str, expected_hash_hex: str) -> bool:
    """常量时间比较：token 的 SHA-256 是否等于存储的摘要.

    token 为空串也走比较（比较空摘要），不提前返回，避免"存在性"时序差。
    """
    candidate = sha256_hex(token)
    return hmac.compare_digest(candidate, expected_hash_hex)


def sign_user_id(secret: str, user_id: str) -> str:
    """生成 X-User-Sig：HMAC-SHA256(secret, user_id) 的小写 hex."""
    return hmac.new(
        secret.encode("utf-8"), user_id.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def verify_user_sig(secret: str, user_id: str, sig: str) -> bool:
    """常量时间校验 X-User-Sig；sig 非法（非 hex/长度不符）一律 False."""
    if not sig:
        return False
    expected = sign_user_id(secret, user_id)
    return hmac.compare_digest(expected, sig.strip().lower())


def extract_bearer(header_value: str | None) -> str | None:
    """从 Authorization 头取 Bearer token；不合规返回 None（不猜）."""
    if not header_value:
        return None
    parts = header_value.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token if token else None


def lookup_service_by_token(
    token: str, token_hashes: Mapping[str, str]
) -> str | None:
    """在凭证表里定位 caller_service.

    对表内每个服务都做 compare_digest，不因命中而提前 break——
    返回值只给内部用，对外错误统一 401，不泄露"凭证对但服务名错"这类信息。
    """
    found: str | None = None
    for service, expected in token_hashes.items():
        if verify_service_token(token, expected):
            found = service
    return found
