"""凭证摘要匹配与 X-User-Sig 签名.

两处比较都用 hmac.compare_digest（常量时间），杜绝按字节数错的时序侧信道。
签名原文规格未定义处，本单定为 HMAC-SHA256(secret, user_id) 的小写 hex，
README「对接点」一节写明，上游按此生成。
"""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Mapping

# 签名/摘要只可能是 64 位小写十六进制；形状门用它，见 verify_user_sig_any
_HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")


def _compare_hex(expected: str, candidate: str) -> bool:
    """常量时间比较两个 hex 串，一律按 UTF-8 字节比较.

    为什么不用 str 版 hmac.compare_digest：它遇到含非 ASCII 字符的 str 会直接
    抛 TypeError。签名来自请求头，任何客户端都能塞中文/emoji 进去——那会把一次
    「签名被篡改」变成 500（违反 AC2「篡改返回 401」），并且让失败关闭退化成崩溃。
    bytes 版对任意字节都返回布尔值，且长度不同时也是常量时间返回 False。
    """
    return hmac.compare_digest(
        expected.encode("utf-8"), candidate.encode("utf-8")
    )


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
    return _compare_hex(expected_hash_hex, candidate)


def sign_user_id(secret: str, user_id: str) -> str:
    """生成 X-User-Sig：HMAC-SHA256(secret, user_id) 的小写 hex."""
    return hmac.new(
        secret.encode("utf-8"), user_id.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def verify_user_sig_any(secrets, user_id: str, sig: str) -> bool:
    """轮换窗口内任一密钥签出的签名都有效（逐个常量时间比较，不短路泄露）.

    注意：secrets 由 GW_USER_SIG_SECRET 逗号分隔而来，密钥本身不得含逗号。
    """
    if not sig:
        return False
    normalized = sig.strip().lower()
    # 形状门：签名只可能是 64 位 hex。长度/字符集不对的输入在这里就判负——
    # 这不是秘密信息（README 公开写了格式），提前返回不构成侧信道；
    # 反而能挡住「非 ASCII 签名」这类根本不可能合法的输入。
    if not _HEX64.match(normalized):
        return False
    found = False
    for secret in secrets:
        # 不提前 break：命中后仍走完剩余密钥，避免"第几个密钥命中"的时序差
        if _compare_hex(sign_user_id(secret, user_id), normalized):
            found = True
    return found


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
    token: str, token_hashes: Mapping[str, frozenset[str]]
) -> str | None:
    """在凭证表里定位 caller_service.

    对表内**每个服务、每条摘要**都做 compare_digest，不因命中而提前 break——
    返回值只给内部用，对外错误统一 401，不泄露"凭证对但服务名错"这类信息，
    也消除"第几个条目命中"的时序差。
    """
    found: str | None = None
    for service, digests in token_hashes.items():
        for expected in digests:
            if verify_service_token(token, expected):
                found = service
    return found
