"""环境变量配置解析（失败关闭）.

约定（工单 S5-GW-008）：
- GW_SERVICE_TOKENS    : "caller_service:sha256hex[,caller_service:sha256hex]"
                         值是服务凭证的 SHA-256（64 位十六进制），不是明文凭证。
- GW_SERVICE_FEATURES  : "caller_service:feature_a|feature_b[,caller_service:...]"
                         每个 caller_service 允许调用的 feature_code 列表。
                         （规格未给出该列表的环境变量名，本单定义为此名，README 写明对接点。）
- GW_USER_SIG_SECRET   : X-User-Sig 的 HMAC-SHA256 密钥。
- GW_KILL_SWITCH       : "true"（或 "1"，大小写不敏感）时所有功能调用 503 GW_DISABLED。

失败关闭原则：任一必需配置缺失或格式非法 → GatewayConfigError，中间件对请求返回
503 GW_CONFIG_INVALID，绝不放行。错误信息只引用变量名与条目序号，绝不回显配置值，
保证凭证与密钥不会经异常进入日志。
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Mapping

# sha256 摘要：恰好 64 个十六进制字符
_HEX64 = re.compile(r"\A[0-9a-fA-F]{64}\Z")
# 服务名与功能码：小写字母开头，允许小写字母/数字/._-，feature 码额外允许 ':'
_SERVICE_NAME = re.compile(r"\A[a-z][a-z0-9_.\-]{0,63}\Z")
_FEATURE_CODE = re.compile(r"\A[a-z][a-z0-9_.:\-]{0,63}\Z")

ENV_SERVICE_TOKENS = "GW_SERVICE_TOKENS"
ENV_SERVICE_FEATURES = "GW_SERVICE_FEATURES"
ENV_USER_SIG_SECRET = "GW_USER_SIG_SECRET"
ENV_KILL_SWITCH = "GW_KILL_SWITCH"
ENV_KILL_SWITCH_FILE = "GW_KILL_SWITCH_FILE"

# 熔断开关视为"真"的取值集合（大小写不敏感）；其余任何取值一律视为关闭
_KILL_ON = {"true", "1"}


class GatewayConfigError(ValueError):
    """网关配置缺失或非法.消息里只允许出现变量名/规则，不允许出现配置值."""


@dataclass(frozen=True)
class GatewaySettings:
    """一次解析得到的不可变配置快照."""

    # caller_service -> 允许的服务凭证 sha256 集合（小写 hex）
    # 同一服务允许多条摘要并存：凭证轮换的过渡窗口内新旧凭证同时有效
    service_token_hashes: Mapping[str, frozenset[str]]
    # caller_service -> 允许的 feature_code 集合
    service_features: Mapping[str, frozenset[str]]
    # 验签密钥列表：GW_USER_SIG_SECRET 支持逗号分隔多密钥，轮换窗口内并存
    user_sig_secrets: tuple[str, ...]
    kill_switch: bool


def kill_switch_enabled(environ: Mapping[str, str]) -> bool:
    """读取熔断开关，不依赖其余配置的合法性.

    熔断是事故时的一键止血，配置本身损坏时开关也必须生效，
    所以中间件先查这里，再做完整配置解析。

    两条通路，任一命中即熔断：
    1. GW_KILL_SWITCH 取值为 true/1；
    2. GW_KILL_SWITCH_FILE 指向的哨兵文件存在。

    为什么需要第 2 条：环境变量在进程启动时就被固定，改它必须重启进程
    （容器里就是重建 Pod），事故止血会被拖成「改配置 + 等滚动发布」。
    哨兵文件则是每请求现查，运维 `touch /run/gw/kill` 即秒级停用 AI，
    `rm` 即恢复，满足规格里「one-click shutdown」的语义。
    文件不存在、路径为空或不可访问一律视为未熔断——这里只允许「关」的
    判定出错时偏向可用性；真正需要偏保守的是鉴权与授权，不是这个开关。
    """
    if environ.get(ENV_KILL_SWITCH, "").strip().lower() in _KILL_ON:
        return True
    sentinel = environ.get(ENV_KILL_SWITCH_FILE, "").strip()
    if not sentinel:
        return False
    try:
        return os.path.exists(sentinel)
    except OSError:
        # 路径含非法字符等极端情况：当作未熔断，绝不因探测失败把网关打死
        return False


def _entries(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def parse_service_tokens(raw: str) -> dict[str, frozenset[str]]:
    """解析 GW_SERVICE_TOKENS → {service: frozenset(sha256hex)}.

    同一 caller_service 可以出现多条摘要（凭证轮换的过渡窗口内新旧并存）；
    不同服务之间摘要必须唯一，否则两个服务共享凭证，配置错误直接拒绝。
    """
    out: dict[str, set[str]] = {}
    used_hashes: dict[str, str] = {}
    for idx, entry in enumerate(_entries(raw), start=1):
        if ":" not in entry:
            raise GatewayConfigError(
                f"{ENV_SERVICE_TOKENS} entry {idx}: expected 'caller_service:sha256hex'"
            )
        service, _, digest = entry.partition(":")
        service = service.strip().lower()
        digest = digest.strip().lower()
        if not _SERVICE_NAME.match(service):
            raise GatewayConfigError(
                f"{ENV_SERVICE_TOKENS} entry {idx}: invalid caller_service name"
            )
        if not _HEX64.match(digest):
            raise GatewayConfigError(
                f"{ENV_SERVICE_TOKENS} entry {idx}: credential hash must be 64 hex chars"
            )
        owner = used_hashes.get(digest)
        if owner is not None and owner != service:
            raise GatewayConfigError(
                f"{ENV_SERVICE_TOKENS} entry {idx}: credential hash already used by another caller_service"
            )
        used_hashes[digest] = service
        out.setdefault(service, set()).add(digest)
    return {service: frozenset(digests) for service, digests in out.items()}


def parse_service_features(raw: str) -> dict[str, frozenset[str]]:
    """解析 GW_SERVICE_FEATURES → {service: frozenset(feature_code)}."""
    out: dict[str, frozenset[str]] = {}
    for idx, entry in enumerate(_entries(raw), start=1):
        if ":" not in entry:
            raise GatewayConfigError(
                f"{ENV_SERVICE_FEATURES} entry {idx}: expected 'caller_service:feat_a|feat_b'"
            )
        service, _, feats = entry.partition(":")
        service = service.strip().lower()
        if not _SERVICE_NAME.match(service):
            raise GatewayConfigError(
                f"{ENV_SERVICE_FEATURES} entry {idx}: invalid caller_service name"
            )
        codes = [c.strip() for c in feats.split("|") if c.strip()]
        for code in codes:
            if not _FEATURE_CODE.match(code):
                raise GatewayConfigError(
                    f"{ENV_SERVICE_FEATURES} entry {idx}: invalid feature_code"
                )
        if service in out:
            raise GatewayConfigError(
                f"{ENV_SERVICE_FEATURES} entry {idx}: duplicate caller_service"
            )
        # 空列表合法：该服务存在但没有任何功能授权（全部 403）
        out[service] = frozenset(codes)
    return out


def load_settings(environ: Mapping[str, str]) -> GatewaySettings:
    """从环境变量映射完整解析一次配置；任何缺失/非法都抛 GatewayConfigError."""
    tokens_raw = environ.get(ENV_SERVICE_TOKENS, "").strip()
    if not tokens_raw:
        raise GatewayConfigError(f"{ENV_SERVICE_TOKENS} is not set")

    features_raw = environ.get(ENV_SERVICE_FEATURES, "").strip()
    secrets = [s for s in environ.get(ENV_USER_SIG_SECRET, "").split(",") if s.strip()]
    if not secrets:
        raise GatewayConfigError(f"{ENV_USER_SIG_SECRET} is not set")

    tokens = parse_service_tokens(tokens_raw)
    features = parse_service_features(features_raw)

    unknown = set(features) - set(tokens)
    if unknown:
        # 授权表引用了没有凭证的服务，多半是配置写错服务名；不猜，直接拒绝
        raise GatewayConfigError(
            f"{ENV_SERVICE_FEATURES} references unknown caller_service: "
            + ",".join(sorted(unknown))
        )

    return GatewaySettings(
        service_token_hashes=tokens,
        service_features=features,
        user_sig_secrets=tuple(s.strip() for s in secrets),
        kill_switch=kill_switch_enabled(environ),
    )


class GatewaySettingsProvider:
    """按环境变量原始值缓存解析结果；任一相关变量变化即重新解析.

    GW_KILL_SWITCH 不进缓存判定——它每次请求现读，保证事故时改环境变量
    （或重启进程注入）后立刻生效，且不要求其余配置此刻合法。
    """

    _TRACKED = (ENV_SERVICE_TOKENS, ENV_SERVICE_FEATURES, ENV_USER_SIG_SECRET)

    def __init__(self, environ: Mapping[str, str] | None = None) -> None:
        self._environ = environ if environ is not None else os.environ
        self._signature: tuple[str, ...] | None = None
        self._settings: GatewaySettings | None = None

    @property
    def environ(self) -> Mapping[str, str]:
        """暴露只读的原始环境变量映射（熔断开关每请求现读用它）."""
        return self._environ

    def get(self) -> GatewaySettings:
        signature = tuple(self._environ.get(name, "") for name in self._TRACKED)
        if signature != self._signature or self._settings is None:
            self._settings = load_settings(self._environ)
            self._signature = signature
        return self._settings
