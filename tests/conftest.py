"""测试夹具：把鉴权桩应用挂到虚构凭证环境变量上，并抓取全部日志行.

AC4 的落点是这里：用 logging.Handler 收集测试期间产生的**所有**日志记录
（含 message 与异常文本），供测试断言其中搜不到任何测试凭证字符串。
"""

from __future__ import annotations

import logging
from typing import Iterator

import pytest
from fastapi.testclient import TestClient

from gw_auth import GatewaySettingsProvider
from oracle_vectors import TEST_ENV
from stub_app import create_app


class _CaptureHandler(logging.Handler):
    """把日志行实时写进 self.texts（活列表）.

    必须在 emit 里 append：如果等到 yield 时才 snapshot，用例里后续产生的
    日志就漏掉了——AC4 的断言会假绿（曾经踩过）。
    """

    def __init__(self) -> None:
        super().__init__(level=logging.NOTSET)
        self.texts: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.texts.append(self.format(record))
        except Exception:  # pragma: no cover - 格式化失败本身也要被看见
            self.texts.append(f"{record.levelname}:{record.getMessage()}")
        if record.exc_info:
            exc_type, exc_value, _tb = record.exc_info
            # 异常文本单独成行：凭证若被打进 traceback 也能扫到
            self.texts.append(f"{exc_type.__name__}: {exc_value}")


@pytest.fixture()
def log_lines() -> list[str]:
    """整个用例期间的日志文本行（活列表，随日志增长）."""
    handler = _CaptureHandler()
    handler.setFormatter(logging.Formatter("%(levelname)s:%(name)s:%(message)s"))
    root = logging.getLogger()
    previous_level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        yield handler.texts
    finally:
        root.removeHandler(handler)
        root.setLevel(previous_level)


@pytest.fixture()
def provider() -> GatewaySettingsProvider:
    return GatewaySettingsProvider(dict(TEST_ENV))


@pytest.fixture()
def client(provider: GatewaySettingsProvider) -> Iterator[TestClient]:
    with TestClient(create_app(provider)) as test_client:
        yield test_client
