#!/usr/bin/env python3
"""日志脱敏校验器：确认日志文件里搜不到任何凭证信息.

给审核方可直接复现的命令：

    python audit/check_log_clean.py pytest-logs/run.log

判定标准：日志中不得出现 tests/oracle_vectors.py 列出的任何明文测试凭证、
签名密钥、签名值或存储的 SHA-256 摘要。扫描前对每行做大小写归一，
防止 hex 大小写变形绕过。

退出码：0 = 干净；1 = 发现泄露（打印命中行）；2 = 用法/文件错误。
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests"))

from oracle_vectors import FORBIDDEN_IN_LOGS  # noqa: E402


def scan(paths: list[str]) -> int:
    found = 0
    for path in paths:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for lineno, line in enumerate(fh, start=1):
                haystack = line.lower()
                for secret in FORBIDDEN_IN_LOGS:
                    if secret.lower() in haystack:
                        print(f"LEAK {path}:{lineno} contains {secret!r}")
                        print(f"  line: {line.rstrip()}")
                        found += 1
    return found


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: python audit/check_log_clean.py <logfile> [<logfile> ...]")
        return 2
    missing = [p for p in argv[1:] if not os.path.isfile(p)]
    for path in missing:
        print(f"not a file: {path}")
    if missing:
        return 2
    hits = scan(argv[1:])
    if hits:
        print(f"FAIL: {hits} leak(s) found")
        return 1
    print(f"OK: {len(argv) - 1} log file(s) scanned, {len(FORBIDDEN_IN_LOGS)} secrets searched, no hits")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
