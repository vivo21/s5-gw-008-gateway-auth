"""mutcheck：反向验证测试有效性（SOP §4.2）.

做法：把实现故意改成 12 种典型缺陷，逐个跑 pytest，**必须失败**。
如果某个缺陷下测试仍然全绿，说明测试没守住它——那才是真正的缺陷。

用法：
    python audit/mutcheck.py            # 跑全部变异，输出汇总表
每个变异只改一处，跑完立刻还原（用 git 保证工作树干净）。
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# (编号, 说明, 目标文件, 原片段, 变异片段)
MUTATIONS: list[tuple[str, str, str, str, str]] = [
    (
        "M1",
        "凭证比较改回 == （违反『常量时间比较』要求）",
        "gw_auth/signing.py",
        "    candidate = sha256_hex(token)\n    return _compare_hex(expected_hash_hex, candidate)",
        "    candidate = sha256_hex(token)\n    return candidate == expected_hash_hex",
    ),
    (
        "M2",
        "跳过 X-User-Sig 校验（签名形同虚设）",
        "gw_auth/middleware.py",
        "            or not verify_user_sig_any(\n                settings.user_sig_secrets, user_id, user_sig\n            )",
        "            or False",
    ),
    (
        "M3",
        "日志打印凭证明文（违反『日志不得打印凭证』）",
        "gw_auth/middleware.py",
        '            logger.info("gateway rejected: unknown service token path=%s", path)',
        '            logger.info("gateway rejected: unknown service token path=%s token=%s", path, token)',
    ),
    (
        "M4",
        "空功能列表被当成『全部允许』（授权短路写反）",
        "gw_auth/authorization.py",
        "        allowed = settings.service_features.get(ctx.caller_service, frozenset())\n        if code not in allowed:",
        "        allowed = settings.service_features.get(ctx.caller_service, frozenset())\n        if allowed and code not in allowed:",
    ),
    (
        "M5",
        "熔断开关不生效（止血能力丢失）",
        "gw_auth/middleware.py",
        "        if kill_switch_enabled(environ):",
        "        if False:",
    ),
    (
        "M6",
        "配置非法时吞掉异常继续放行（失败开放）",
        "gw_auth/middleware.py",
        "        except GatewayConfigError as exc:",
        "        except GatewayConfigError as exc:\n            pass\n        if False:",
    ),
    (
        "M7",
        "摘要算法换成 md5（与 GW_SERVICE_TOKENS 约定不符）",
        "gw_auth/signing.py",
        '    return hashlib.sha256(text.encode("utf-8")).hexdigest()',
        '    return hashlib.md5(text.encode("utf-8")).hexdigest()',
    ),
    (
        "M8",
        "签名原文多拼了 caller_service（与上游约定不一致）",
        "gw_auth/signing.py",
        '        secret.encode("utf-8"), user_id.encode("utf-8"), hashlib.sha256',
        '        secret.encode("utf-8"), (user_id + "|extra").encode("utf-8"), hashlib.sha256',
    ),
    (
        "M9",
        "把存储的摘要本身当凭证接受（摘要重放防线失效）",
        "gw_auth/signing.py",
        "    candidate = sha256_hex(token)\n    return _compare_hex(expected_hash_hex, candidate)",
        "    candidate = sha256_hex(token)\n    return _compare_hex(expected_hash_hex, candidate) or hmac.compare_digest(token.encode(), expected_hash_hex.encode())",
    ),
    (
        "M10",
        "轮换窗口只认第一条摘要（多摘要解析被吃掉）",
        "gw_auth/config.py",
        "        out.setdefault(service, set()).add(digest)",
        "        out.setdefault(service, set())\n        if not out[service]:\n            out[service].add(digest)",
    ),
    (
        "M11",
        "头名不做小写归一（HTTP 头名大小写不敏感被破坏）",
        "gw_auth/middleware.py",
        '        name = raw_name.decode("latin-1").lower()',
        '        name = raw_name.decode("latin-1")',
    ),
    (
        "M12",
        "重复鉴权头改成『取末值』宽容处理（失败关闭被改成失败开放）",
        "gw_auth/middleware.py",
        "        if name in out:\n            duplicates.add(name)\n            continue\n        out[name] = raw_value.decode(\"latin-1\")",
        "        out[name] = raw_value.decode(\"latin-1\")",
    ),
    (
        "M13",
        "签名校验退回「str 版 compare_digest 且无格式门」（非 ASCII 签名打成 500）",
        "gw_auth/signing.py",
        "    if not _HEX64.match(normalized):\n        return False\n    found = False\n    for secret in secrets:\n        # 不提前 break：命中后仍走完剩余密钥，避免\"第几个密钥命中\"的时序差\n        if _compare_hex(sign_user_id(secret, user_id), normalized):\n            found = True\n    return found",
        "    found = False\n    for secret in secrets:\n        if hmac.compare_digest(sign_user_id(secret, user_id), normalized):\n            found = True\n    return found",
    ),
    (
        "M14",
        "哨兵文件熔断失效（一键止血只剩需重启的环境变量通路）",
        "gw_auth/config.py",
        "    try:\n        return os.path.exists(sentinel)",
        "    try:\n        return False",
    ),
]

TARGET_TESTS = {
    "M1": "tests/test_middleware_ordering.py::test_service_token_and_signature_compare_in_constant_time",
    "M2": "tests/test_ac2_user_signature.py",
    "M3": "tests/test_ac4_logs_have_no_credentials.py",
    "M4": "tests/test_ac1_service_credentials_and_feature_authz.py::test_ac1_service_with_empty_feature_list_always_403",
    "M5": "tests/test_ac3_kill_switch.py",
    "M6": "tests/test_middleware_ordering.py::test_invalid_config_yields_503_not_500",
    "M7": "tests/test_config_parsing.py::test_sha256_hex_matches_public_vector",
    "M8": "tests/test_ac2_user_signature.py::test_signature_matches_openssl_vector",
    "M9": "tests/test_ac1_service_credentials_and_feature_authz.py::test_ac1_raw_hash_as_token_returns_401",
    "M10": "tests/test_config_parsing.py::test_parse_service_tokens_allows_two_hashes_for_same_service",
    "M11": "tests/test_middleware_ordering.py::test_header_names_are_case_insensitive",
    "M12": "tests/test_middleware_ordering.py::test_duplicate_auth_headers_are_rejected",
    "M13": "tests/test_ac2_user_signature.py::test_ac2_non_ascii_signature_returns_401_not_500",
    "M14": "tests/test_ac3_kill_switch.py::test_ac3_sentinel_file_blocks_calls_without_restart",
}


def run_pytest(target: str) -> tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "--no-header", "-p", "no:cacheprovider", target],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    return proc.returncode, (proc.stdout + proc.stderr)[-400:]


def main() -> int:
    results: list[tuple[str, str, str, str]] = []
    for mid, desc, rel_path, old, new in MUTATIONS:
        path = ROOT / rel_path
        original = path.read_text(encoding="utf-8")
        if old not in original:
            results.append((mid, desc, "SKIPPED", "anchor not found in source"))
            continue
        try:
            path.write_text(original.replace(old, new, 1), encoding="utf-8")
            code, tail = run_pytest(TARGET_TESTS[mid])
            if code != 0:
                results.append((mid, desc, "CAUGHT", tail.splitlines()[-2] if tail else ""))
            else:
                results.append((mid, desc, "MISSED", "tests stayed green - coverage gap!"))
        finally:
            path.write_text(original, encoding="utf-8")

    width = max(len(m) for m, *_ in results)
    print(f"\n{'ID':<{width}} {'RESULT':<8} DEFECT")
    for mid, desc, verdict, note in results:
        print(f"{mid:<{width}} {verdict:<8} {desc}")
        if verdict != "CAUGHT":
            print(f"{'':<{width}} {'':<8} {note}")
    missed = [r for r in results if r[2] != "CAUGHT"]
    print(f"\n{len(results) - len(missed)}/{len(results)} mutations caught")
    return 1 if missed else 0


if __name__ == "__main__":
    raise SystemExit(main())
