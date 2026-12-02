"""独立 oracle：全部期望值由 **非 Python 工具** 算出，不由被测实现生成.

来源（可复现命令，见 README「独立校验」一节，2026-12-02 实跑）：
  printf '%s' '<文本>' | sha256sum
      → sha256sum (GNU coreutils) 8.32
  printf '%s' '<user_id>' | openssl dgst -sha256 -hmac '<secret>' -hex
      → OpenSSL 3.5.7 9 Jun 2026

为什么这么做：如果测试里的哈希/签名是用被测代码算出来的，测试只能证明
「实现和自己一致」，永远发现不了算法本身写错（比如签错了字段）。
这里刻意用 sha256sum / openssl 这两条独立路径产出字面量。

所有凭证都是虚构测试数据，不对应任何真实系统。
"""

# ── 虚构测试凭证（明文只出现在测试与 README 示例里，绝不进日志）────────────
TEST_CRM_TOKEN = "gwtest-crm-token-7Kd9xQ"
TEST_MINI_TOKEN = "gwtest-mini-token-4Zp8wR"
TEST_AUDIT_TOKEN = "gwtest-audit-token-5Yt1jH"
TEST_WRONG_TOKEN = "gwtest-wrong-token-0Xq2mK"
TEST_SIG_SECRET = "gwtest-sig-secret-Mz3qLp"
TEST_WRONG_SECRET = "wrong-secret-Jk8rWq"
# 轮换演练用（虚构）：同一服务的新凭证、新的签名密钥
TEST_CRM_ROTATED_TOKEN = "gwtest-crm-rotated-3Wq7fB"
TEST_SIG_SECRET_ROTATED = "gwtest-sig-rotated-Bn4tYs"

# ── sha256sum 算出的凭证摘要（写进 GW_SERVICE_TOKENS 的值）─────────────────
CRM_TOKEN_HASH = "51592d325d744bfbb67ff176bab3b345cad1631f9047bcf515fdba89882e1029"
MINI_TOKEN_HASH = "cf1a81b1d6c1c929babc1640f25e40b4475fc718b2821b6d72968e82482b6863"
AUDIT_TOKEN_HASH = "7728beb62309642391127ee458fd7f8d91a21f47a3ed69b5043cbf007de2c470"
WRONG_TOKEN_HASH = "3ac4b38bda0e8952b16827aa307613118c4e3ef59f71f46dfc68496dc1b144a2"
CRM_ROTATED_TOKEN_HASH = "095002fc14c15dc10c76defa6e46e2f9a51ab1b29d97dcfa33154140834d5fd8"

# 公开校验向量（NIST 常用示例输入 "abc"）
ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

# ── openssl 算出的 X-User-Sig（HMAC-SHA256(secret, user_id) 小写 hex）──────
USER_ID = "u-2f7c9a"
USER_SIG = "a06f0e67fdddee85605678028744c779b8c5d35005b6974795fb06fe9c1a9a8a"
USER_ID_2 = "u-9b0d41"
USER_SIG_2 = "fb866b861e3c4110fbf9d6e1e43088dcfc87a26619785904164eed6a92927ce1"
# 同一 user_id 用错误密钥得到的签名（用于「密钥不匹配」用例）
USER_SIG_WRONG_SECRET = "ebd1d2930232252d063e466245000bcc064e6186cc0028db8724f6d78cc799c7"
# 轮换后的新密钥对同一 user_id 的签名（轮换演练用例）
USER_SIG_ROTATED = "a96d4cdbe0e18ddc0f34fcc67a21a142325596a51f30baf1086379f09a046fad"
# UTF-8 用户 id 的签名（覆盖非 ASCII 输入）
USER_ID_UNICODE = "用户-01"
USER_SIG_UNICODE = "581ae108f6498c821f4ad5b664127aff8ed4f21796f42df7f085fde2f7dc13ed"

# ── 本单测试用的环境变量快照（哈希全部来自 sha256sum）──────────────────────
# audit-service 故意配空功能列表：证明「凭证有效但零授权」这条路是 403 而不是放行
TEST_ENV = {
    "GW_SERVICE_TOKENS": (
        f"crm-service:{CRM_TOKEN_HASH},"
        f"mini-program-service:{MINI_TOKEN_HASH},"
        f"audit-service:{AUDIT_TOKEN_HASH}"
    ),
    "GW_SERVICE_FEATURES": (
        "crm-service:ai.summary.generate|ai.quota.read,"
        "mini-program-service:ai.summary.generate,"
        "audit-service:"
    ),
    "GW_USER_SIG_SECRET": TEST_SIG_SECRET,
}

# AC4 扫描时禁止出现在任何日志行里的字符串
FORBIDDEN_IN_LOGS = (
    TEST_CRM_TOKEN,
    TEST_MINI_TOKEN,
    TEST_AUDIT_TOKEN,
    TEST_WRONG_TOKEN,
    TEST_SIG_SECRET,
    TEST_WRONG_SECRET,
    TEST_CRM_ROTATED_TOKEN,
    TEST_SIG_SECRET_ROTATED,
    USER_SIG,
    USER_SIG_2,
    USER_SIG_WRONG_SECRET,
    USER_SIG_UNICODE,
    USER_SIG_ROTATED,
    # 存储的摘要也不许出现：日志泄露摘要等于离线爆破素材
    CRM_TOKEN_HASH,
    MINI_TOKEN_HASH,
    AUDIT_TOKEN_HASH,
    WRONG_TOKEN_HASH,
    CRM_ROTATED_TOKEN_HASH,
)
