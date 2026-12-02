"""验收标准 4：测试运行日志中搜索不到测试用凭证字符串（测试断言）.

两条独立断言路径：
1. 进程内 logging.Handler 抓取用例期间产生的全部日志记录（含 exception 文本）；
2. pytest 的 log_file 落盘文件（pytest.ini 里配置）逐行扫描。

扫描对象不只是明文凭证：签名值、签名密钥、存储的 SHA-256 摘要一并扫——
摘要一旦进日志，等于给攻击者离线爆破素材。
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from helpers import auth_headers
from gw_auth import GatewaySettingsProvider
from gw_auth.config import GatewayConfigError, load_settings
from oracle_vectors import (
    FORBIDDEN_IN_LOGS,
    CRM_TOKEN_HASH,
    MINI_TOKEN_HASH,
    TEST_AUDIT_TOKEN,
    TEST_CRM_TOKEN,
    TEST_ENV,
    TEST_MINI_TOKEN,
    TEST_SIG_SECRET,
    TEST_WRONG_TOKEN,
    USER_ID,
    USER_SIG,
)
from stub_app import create_app


def _assert_clean(lines: list[str]) -> None:
    """逐行扫描：任一禁止字符串出现就失败，并指出第几行."""
    assert lines, "日志抓取为空——测试本身没有产生日志，断言无意义"
    for lineno, line in enumerate(lines, start=1):
        for secret in FORBIDDEN_IN_LOGS:
            assert secret not in line, (
                f"日志第 {lineno} 行泄露凭证信息: {line!r}"
            )


def test_ac4_no_credentials_in_captured_logs(client, log_lines):
    """AC4：跑一轮完整鉴权矩阵，日志里搜不到任何测试凭证串.

    每条拒绝路径都必须用**禁止清单里的**凭证串去打（mutcheck M3 抓到过：
    如果坏 token 用随意字符串，日志泄露检测会假绿）。
    """
    good = auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG)
    client.post("/api/v1/ai/ai.summary.generate")                                       # 401 缺凭证
    client.post("/api/v1/ai/ai.summary.generate",
                headers=auth_headers(TEST_WRONG_TOKEN, USER_ID, USER_SIG))              # 401 凭证错
    client.post("/api/v1/ai/ai.summary.generate",
                headers=auth_headers(TEST_MINI_TOKEN, USER_ID, USER_SIG))               # 403 越权（合法凭证进内部）
    client.post("/api/v1/ai/ai.summary.generate", headers=good)                         # 200
    client.post("/api/v1/ai/ai.summary.generate",
                headers=auth_headers(TEST_CRM_TOKEN, USER_ID, USER_SIG[:-1] + "f"))     # 401 签名篡改
    client.post("/api/v1/ai/ai.summary.generate",
                headers=auth_headers(TEST_AUDIT_TOKEN, USER_ID, USER_SIG))              # 403 零授权
    client.get("/api/v1/quota/me", headers=good)                                        # 200
    # 熔断分支也会写日志
    with _kill_client() as kill_client:
        kill_client.post("/api/v1/ai/ai.summary.generate", headers=good)                # 503

    _assert_clean(log_lines)
    # 断言不是空跑：这一轮至少产生过日志（否则 _assert_clean 的 lines 非空检查会漏掉）
    assert any("gateway" in line for line in log_lines), "鉴权路径没产生日志，断言无意义"


def _kill_client():
    env = {**TEST_ENV, "GW_KILL_SWITCH": "true"}
    return TestClient(create_app(GatewaySettingsProvider(dict(env))))


def test_ac4_invalid_config_errors_never_echo_values():
    """AC4 补充：配置非法时抛出的异常文本只含变量名，不回显密钥/摘要.

    异常文本最容易被 logger.exception 打进日志，所以这里直接断言异常本身干净。
    """
    bad_cases = [
        {"GW_SERVICE_TOKENS": "svc:not-a-hex", "GW_USER_SIG_SECRET": TEST_SIG_SECRET},
        {"GW_SERVICE_TOKENS": f"svc:{CRM_TOKEN_HASH}", "GW_USER_SIG_SECRET": ""},
        {"GW_SERVICE_TOKENS": "", "GW_USER_SIG_SECRET": TEST_SIG_SECRET},
        {
            "GW_SERVICE_TOKENS": f"svc:{CRM_TOKEN_HASH}",
            "GW_SERVICE_FEATURES": f"typo-svc:ai.x",
            "GW_USER_SIG_SECRET": TEST_SIG_SECRET,
        },
    ]
    for env in bad_cases:
        with pytest.raises(GatewayConfigError) as excinfo:
            load_settings(env)
        message = str(excinfo.value)
        for secret in (TEST_SIG_SECRET, CRM_TOKEN_HASH, MINI_TOKEN_HASH):
            assert secret not in message, f"异常文本泄露配置值: {message!r}"
        # 异常文本必须能定位问题：至少提到某个变量名
        assert "GW_" in message


def test_ac4_pytest_log_file_is_clean():
    """AC4 落盘路径：扫 pytest 自己的 log_file（跨进程/跨用例的全量日志）.

    log_file 由本次会话前面产生的记录逐步写入，同一会话内的顺序不保证包含全部，
    所以这条断言扫的是**当前已落盘**的内容；完整运行后 run.log 会被最终校验
    （见 tests/run_log_check.py，作为最后执行的用例）。
    """
    path = os.path.join(os.path.dirname(__file__), "..", "pytest-logs", "run.log")
    if not os.path.exists(path):  # pragma: no cover
        pytest.skip("log_file 未生成")
    with open(path, "r", encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    # 允许为空（本用例可能早于任何日志写入），非空则必须干净
    for lineno, line in enumerate(lines, start=1):
        for secret in FORBIDDEN_IN_LOGS:
            assert secret not in line, f"落盘日志第 {lineno} 行泄露凭证信息"


def test_ac4_final_log_scan_over_whole_run():
    """AC4：用真实解释器跑一次 grep 等价扫描，独立于测试进程内的断言.

    这条给审核方可直接复现的证据：`python audit/check_log_clean.py pytest-logs/run.log`。
    测试里做同样扫描，保证 CI 里没人手跑也不会漏。
    """
    script = os.path.join(os.path.dirname(__file__), "..", "audit", "check_log_clean.py")
    logfile = os.path.join(os.path.dirname(__file__), "..", "pytest-logs", "run.log")
    if not os.path.exists(logfile):  # pragma: no cover
        pytest.skip("log_file 未生成")
    proc = subprocess.run(
        [sys.executable, script, logfile], capture_output=True, text=True
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
