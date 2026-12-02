# S5-GW-008 · 网关入口鉴权（调用方服务凭证 / 功能授权 / 全局熔断开关）

会员空间平台 · Stage「AI 辅助工具」· 模块「模型网关与 AI 复核队列」。

本工单只实现**网关入口鉴权**：内部服务怎么被认出来、能调用哪些 AI 功能、
事故时怎么一键停用 AI。真正的模型调用路由来自其他工单，本单以接口桩演示挂法。

- 技术栈：Python 3.11+ / FastAPI（本机实测 3.13.14、FastAPI 0.165.0、Starlette 1.10.0、httpx 0.28.1、pytest 9.2.0）
- 数据：全部为虚构测试数据，不含任何真实个人或企业信息
- 依赖：无（不需要数据库/Redis，可独立运行与验收）

---

## 1. 运行与测试

```bash
pip install -r requirements.txt   # fastapi / starlette / httpx / pytest / uvicorn
python -m pytest                  # 全部测试
python -m pytest -v               # 看每条用例名
```

无需 `pip install -e`：根目录 `conftest.py` 已把仓库根加入 `sys.path`，
全新 clone 后装完依赖直接跑即可。

测试产物 `pytest-logs/run.log` 由 pytest 自动落盘（`pytest.ini` 配置），
用于验收标准 4 的日志脱敏检查。

```
100 passed in 1.28s
```

（2026-12-02 本机实跑，Python 3.13.14，`python -m pytest` 输出的汇总行；
耗时随机器负载在约 1.25–1.35s 间抖动，用例数 100 恒定。
用例与验收标准的对应关系见 §6 映射表。）

两条独立审计脚本（不属于测试，供复核方直接复现）：

```bash
python audit/check_log_clean.py pytest-logs/run.log   # 日志脱敏扫描
python audit/mutcheck.py                              # 测试有效性反向验证（见 §6）
python audit/smoke_uvicorn.py                         # 真起 uvicorn 打 5 条真实 HTTP 请求
```

起本地服务做手工联调：

```bash
uvicorn stub_app:app --port 8000   # 需先 export 下面四个环境变量
```

---

## 2. 配置说明（全部只从环境变量读取）

| 环境变量 | 必填 | 格式 | 说明 |
|---|---|---|---|
| `GW_SERVICE_TOKENS` | 是 | `caller_service:sha256hex`，逗号分隔 | 值是该内部服务凭证的 **SHA-256 摘要**（64 位十六进制），**不是明文凭证**。同一服务可写多条（轮换过渡窗口，见 §4）。不同服务之间摘要不得重复。 |
| `GW_SERVICE_FEATURES` | 是 | `caller_service:feat_a\|feat_b`，逗号分隔 | 每个调用方允许的功能码列表。**空列表合法**（该服务存在但零授权，任何功能都 403）。功能码用小写点分，如 `ai.summary.generate`。 |
| `GW_USER_SIG_SECRET` | 是 | 密钥字符串；逗号分隔可写多个 | `X-User-Sig` 的 HMAC-SHA256 密钥。多个 = 轮换过渡窗口内并存（§4）。 |
| `GW_KILL_SWITCH` | 否 | `true` / `1`（大小写不敏感） | 熔断开关。为真时**所有**功能调用返回 `503 GW_DISABLED`。 |
| `GW_KILL_SWITCH_FILE` | 否 | 文件路径 | 熔断哨兵。该文件**存在**即熔断（`503 GW_DISABLED`），每请求现查，`touch` 秒级生效、`rm` 立即恢复，**不需要重启进程**。与上一项是"或"关系。 |

生成摘要（部署前用，明文凭证只出现在服务方自己的环境变量里）：

```bash
printf '%s' '<该服务的凭证明文>' | sha256sum     # 取前 64 位写入 GW_SERVICE_TOKENS
```

示例（虚构值，仅示范格式）：

```bash
export GW_SERVICE_TOKENS='crm-service:51592d325d744bfbb67ff176bab3b345cad1631f9047bcf515fdba89882e1029,mini-program-service:cf1a81b1d6c1c929babc1640f25e40b4475fc718b2821b6d72968e82482b6863'
export GW_SERVICE_FEATURES='crm-service:ai.summary.generate|ai.quota.read,mini-program-service:ai.summary.generate'
export GW_USER_SIG_SECRET='<32位以上随机串>'
export GW_KILL_SWITCH=false
```

### 失败关闭（fail-closed）

任一必需变量缺失或格式非法 → 鉴权整体不可用，请求返回 `503 GW_CONFIG_INVALID`，
而不是放行或抛 500。异常文本只含变量名与条目序号，绝不回显配置值。

---

## 3. 判定顺序（排障时先看哪个错误码）

```
请求 → 是否豁免路径(/healthz /readyz /metrics)？是 → 直接放行
     ① GW_KILL_SWITCH 为真 或 哨兵文件存在 → 503 GW_DISABLED
     ② 配置缺失/非法                → 503 GW_CONFIG_INVALID
     ③ Authorization 凭证不通过      → 401 GW_INVALID_CREDENTIAL
     ④ X-User-Id / X-User-Sig 不通过 → 401 GW_INVALID_USER_SIG
     ⑤ 功能未授权                   → 403 FEATURE_NOT_ALLOWED
     → 通过：把 caller_service / user_id 挂到 request.state.gateway
```

熔断排在配置校验**之前**：配置本身写坏时，止血开关仍必须能停用 AI。

第 ③ 步先于第 ⑤ 步是刻意的，符合 RFC 7235 的 401/403 语义：**先确认"你是谁"，
再判断"你能不能做这件事"**。因此「凭证或签名不合法 + 调用了未授权功能」时返回
的是 401 而不是 403——身份都未确立，谈授权没有意义。验收标准 1 第 3 条描述的
越权场景（合法凭证、合法签名、功能未授权）走的正是第 ⑤ 步，返回 403。

### 一键止血（事故时怎么做）

```bash
touch /run/gw/kill        # 立即生效：所有功能调用返回 503 GW_DISABLED
rm /run/gw/kill           # 立即恢复：下一个请求即正常鉴权
```

这条通路不依赖进程重启，也不需要改动其余配置（配置写坏时仍然生效）。
若部署环境无法写入共享路径，可退回环境变量 `GW_KILL_SWITCH`，代价是需要
重建进程/Pod 才能读到新值。

错误体统一为：

```json
{ "error": { "code": "GW_DISABLED", "message": "AI gateway is disabled by GW_KILL_SWITCH" } }
```

### 凭证与签名

- `Authorization: Bearer <service_token>` → 网关算 `sha256(token)`，
  与 `GW_SERVICE_TOKENS` 里的摘要做 **`hmac.compare_digest` 常量时间比较**；
  对表内每个服务、每条摘要都走完，不因命中提前返回，消除时序差。
- 把存储的摘要本身当凭证提交**必定 401**（网关算的是 `sha256(token)`，
  `sha256(hash) != hash`）——配置泄露不等于凭证可用。
- `X-User-Sig = HMAC-SHA256(GW_USER_SIG_SECRET, X-User-Id)` 的小写十六进制。
  校验同样走 `compare_digest`；hex 大小写变形不影响结果。
- 重复的鉴权头（代理改写风险）一律按缺失处理成 401，不做拼接或取末值猜测。

---

## 4. 凭证轮换步骤

**设计前提**：同一 `caller_service` 在 `GW_SERVICE_TOKENS` 里可以并存多条摘要，
`GW_USER_SIG_SECRET` 可以逗号分隔多个密钥。轮换因此可以「先双写、再收口」，
过渡窗口内新旧凭证同时有效，**不需要停网关、不会出现 401 抖动**。

以轮换 `crm-service` 的凭证为例（密钥轮换同理，见第 5 步）：

1. **生成新凭证**：在调用方服务侧生成高熵随机串（≥32 字符），只存在调用方的
   环境变量/密钥管理系统里。计算其摘要：
   `printf '%s' '<新凭证>' | sha256sum`
2. **双写**：在网关的 `GW_SERVICE_TOKENS` 里**追加**新摘要，保留旧摘要：
   ```
   GW_SERVICE_TOKENS='crm-service:<旧摘要>,crm-service:<新摘要>,<其他服务不变>'
   ```
   重启/热加载网关（配置缓存按环境变量原值判定失效，改了就必须重载）。
   此时新旧凭证都能用。
3. **切换调用方**：把 `crm-service` 的环境变量换成新凭证，滚动重启该服务。
   期间新老实例并存也不受影响。
4. **收口**：观察日志确认已无旧凭证流量后，从 `GW_SERVICE_TOKENS` 删掉旧摘要，
   只留 `crm-service:<新摘要>`。旧凭证立即失效。
5. **轮换 `GW_USER_SIG_SECRET`**：双写 `GW_USER_SIG_SECRET='<旧密钥>,<新密钥>'`，
   让上游（小程序网关/官网 BFF）逐个切到新密钥签名，最后删旧密钥。
   两个系统的签名密钥必须同步切换，否则会整片 401。
6. **泄露应急**：若凭证或摘要疑似泄露，**跳过第 3、4 步直接收口**：
   删掉泄露摘要、只留新摘要，并同步轮换 `GW_USER_SIG_SECRET`。
   注意：日志里只有 `caller_service` 名与功能码，没有凭证或摘要，
   所以日志本身不是泄露源。

轮换全程可用日志确认状态：网关每次只写 `caller=<服务名>` 与功能码，
绝不写凭证、摘要、签名或密钥。

---

## 5. 对接点（给其他工单）

规格未定义的两处，本单做了明确约定，集成时按此对齐：

1. **功能授权表的环境变量名**：规格只给了 `GW_SERVICE_TOKENS`，没有给
   「每个 caller_service 的 feature_code 列表」的变量名。本单定义为
   **`GW_SERVICE_FEATURES`**。若平台另有约定名，改 `gw_auth/config.py`
   顶部的 `ENV_SERVICE_FEATURES` 常量即可，其余代码无需改动。
2. **`X-User-Sig` 的签名原文**：规格只说是 HMAC-SHA256、密钥
   `GW_USER_SIG_SECRET`，未定义签名内容。本单定为 **`HMAC-SHA256(secret, X-User-Id)`**
   的小写 hex。上游若要改成含时间戳/请求体的签名，只需改
   `gw_auth/signing.py` 的 `sign_user_id()`（一处），并同步更新测试里的
   openssl 期望值。

挂法（两种，见 `stub_app.py`）：

```python
from gw_auth import GatewayAuthMiddleware, GatewaySettingsProvider, require_feature
from gw_auth.authorization import install_exception_handler

provider = GatewaySettingsProvider()          # 默认读 os.environ
app = FastAPI()
app.add_middleware(GatewayAuthMiddleware, settings_provider=provider)
install_exception_handler(app)                # 401/403/503 错误体结构一致

# 统一入口：功能码来自路径
@app.post("/api/v1/ai/{feature_code}")
def invoke(feature_code, ctx=Depends(require_feature(None, provider))): ...

# 专属路由：功能码写死在代码里
@app.get("/api/v1/quota/me")
def quota(ctx=Depends(require_feature("ai.quota.read", provider))): ...
```

`ctx` 是 `GatewayContext(caller_service=..., user_id=...)`，
后续配额与审计工单直接消费它。豁免路径通过
`add_middleware(GatewayAuthMiddleware, exempt_paths=frozenset({"/healthz", ...}))` 调整。

依赖其他工单的接口：本单不需要任何外部接口，桩应用自带两条演示路由，
不做任何模型调用。

---

## 6. 验收标准 → 测试映射

| # | 验收标准 | 测试文件 · 用例 |
|---|---|---|
| 1 | 无凭证 401 / 凭证错误 401 / 越权 403 | `tests/test_ac1_service_credentials_and_feature_authz.py`：`test_ac1_no_authorization_header_returns_401`、`test_ac1_wrong_token_returns_401`、`test_ac1_unauthorized_feature_returns_403` |
| 2 | `X-User-Sig` 被篡改返回 401 | `tests/test_ac2_user_signature.py`：`test_ac2_tampered_signature_returns_401`（另覆盖换 user_id、换密钥、删头、畸形 hex、**非 ASCII 字节**——`test_ac2_non_ascii_signature_returns_401_not_500`） |
| 3 | `GW_KILL_SWITCH=true` 后任意功能 503 且 `error.code = GW_DISABLED` | `tests/test_ac3_kill_switch.py`：`test_ac3_kill_switch_true_blocks_every_feature`（逐端点参数化）+ `test_ac3_sentinel_file_blocks_calls_without_restart`（哨兵文件，同名进程内 touch 即生效） |
| 4 | 测试运行日志搜不到测试凭证（测试断言） | `tests/test_ac4_logs_have_no_credentials.py`：进程内 handler 断言 + 落盘 `run.log` 扫描 + 外部脚本 `audit/check_log_clean.py` 三路 |

覆盖 AC 之外的行为：判定顺序短路、豁免路径、重复鉴权头按缺失处理（失败关闭）、
头名大小写不敏感（绕过 HTTP 客户端直接喂原始 ASGI scope 的大小写混排头）、
摘要重放、失败关闭、
配置缓存随轮换失效、轮换过渡窗口（`tests/test_credential_rotation.py`）、
常量时间比较行为验证（`tests/test_middleware_ordering.py`）、
签名与 openssl 的批量差分交叉校验（`tests/test_ac2_user_signature.py`）。

### 测试有效性反向验证（mutcheck）

`python audit/mutcheck.py` 把实现故意改坏 14 种典型缺陷，逐个确认测试**必须变红**：

```
M1  凭证比较改回 ==                 CAUGHT
M2  跳过 X-User-Sig 校验            CAUGHT
M3  日志打印凭证明文                CAUGHT
M4  空功能列表当成全部允许          CAUGHT
M5  熔断开关不生效                  CAUGHT
M6  配置非法时继续放行              CAUGHT
M7  摘要算法换成 md5                CAUGHT
M8  签名原文多拼字段                CAUGHT
M9  接受摘要本身当凭证              CAUGHT
M10 轮换窗口只认第一条摘要          CAUGHT
M11 头名不做小写归一                CAUGHT
M12 重复鉴权头改成取末值宽容处理    CAUGHT
M13 签名校验退回 str 版无格式门     CAUGHT
M14 哨兵文件熔断失效               CAUGHT
14/14 mutations caught
```

> M3 是实测中真实抓到的覆盖洞：最初的 AC4 用例用随意字符串去打 401，
> 把凭证打进日志也不会报警。已改为每条拒绝路径都用禁止清单里的凭证串。
>
> M11 同样抓到一个真洞：第一版大小写用例通过 TestClient 传大写头名，
> 但 httpx 在传输层就把头名转成小写，等于没测——删掉 `.lower()` 测试仍绿。
> 已改为绕过 HTTP 客户端、直接向 ASGI 应用喂原始 scope 的大小写混排头。
>
> M13 对应交付前复核发现的一个真缺陷：`hmac.compare_digest` 的 **str** 版本
> 遇到含非 ASCII 的字符串会抛 `TypeError`。签名取自来请求头，任何客户端塞一个
> 中文/emoji 签名就能把「签名被篡改」打成 **500**，既违反 AC2 的 401 要求，
> 也让失败关闭退化成崩溃。现已改为「64 位 hex 形状门 + bytes 比较」，
> 并由 `test_ac2_non_ascii_signature_returns_401_not_500` 守住回归。

### 独立校验（期望值不由实现自证）

测试里的哈希与签名期望值全部由 **非 Python 工具**产出
（`tests/oracle_vectors.py` 记录了来源版本）：

```bash
printf '%s' 'abc' | sha256sum                                    # sha256sum (GNU coreutils) 8.32
printf '%s' 'u-2f7c9a' | openssl dgst -sha256 -hmac 'gwtest-sig-secret-Mz3qLp' -hex   # OpenSSL 3.5.7
```

另有 NIST 公开向量校验摘要实现：
`sha256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`。

---

## 7. 已知取舍

- `GW_SERVICE_FEATURES` 用环境变量而非数据库表：规格要求
  「配置与密钥只从环境变量读取」，且本单无依赖。若日后要按租户动态授权，
  替换 `GatewaySettingsProvider.get()` 的实现即可，中间件与依赖不变。
- 签名不带时间戳，因此**不防签名重放**（拿到一次合法请求头可重复使用）。
  规格未要求防重放；如需，改 `sign_user_id()` 纳入时间戳并由上游同步，本单留了单点接口。
- 豁免路径默认 `/healthz`、`/readyz`、`/metrics`，写死为可配置参数，
  未做前缀通配（避免有人误配 `/api` 把整片网关开洞）。
- 熔断有两条通路：`GW_KILL_SWITCH`（环境变量，需进程读到新值，即重启或注入）
  与 `GW_KILL_SWITCH_FILE`（哨兵文件，每请求现查，`touch` 即生效）。
  后者是"一键止血"的主通路；前者保留兼容，也用于无法写共享路径的部署。
  两者都不参与配置解析缓存判定，所以其余配置写坏时熔断仍然生效。
  哨兵路径探测失败（路径非法等极端情况）按**未熔断**处理——这个开关只在
  明确命中时才关停，避免因探测异常把网关整体打死。
- **`X-User-Id` 必须是 ASCII**。HTTP 头按 RFC 7230 是字节串，ASGI 层以
  latin-1 映射为字符串，UTF-8 中文 id 到这里会变成另一串字符、签名必然对不上
  （返回 401，不会误放行）。上游若用非 ASCII 身份，请改用 ASCII 标识
  （UUID / 数字 id）或先做 percent-encoding。`sign_user_id()` 本身按 UTF-8
  字节计算，函数级支持非 ASCII（`test_signature_matches_openssl_vector` 有向量），
  但 HTTP 传输层不做隐式转码。
- 签名校验对**形状**做前置判断（必须 64 位 hex）：格式非法的输入直接判负。
  形状不是秘密（本节已公开约定），因此不构成侧信道；这一步同时挡掉了
  「非 ASCII 签名导致 `compare_digest` 抛 `TypeError` → 500」的缺陷。
