"""端到端冒烟：真起 uvicorn，用真实 HTTP 请求打网关，断状态码.

给复核方的第二条复现路径（不依赖 pytest）：

    python audit/smoke_uvicorn.py

它验证的是「挂到真实 ASGI 服务器上行为一致」，覆盖豁免/缺凭证/错凭证/
合法请求/越权 5 条路径。凭证是虚构测试数据。
"""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402
import uvicorn  # noqa: E402

from gw_auth import sign_user_id  # noqa: E402

TOKEN = "gwtest-crm-token-7Kd9xQ"
SECRET = "gwtest-sig-secret-Mz3qLp"
USER = "u-2f7c9a"
PORT = 8731

os.environ["GW_SERVICE_TOKENS"] = (
    "crm-service:51592d325d744bfbb67ff176bab3b345cad1631f9047bcf515fdba89882e1029"
)
os.environ["GW_SERVICE_FEATURES"] = "crm-service:ai.summary.generate"
os.environ["GW_USER_SIG_SECRET"] = SECRET

import stub_app  # noqa: E402


def main() -> int:
    cfg = uvicorn.Config(stub_app.app, host="127.0.0.1", port=PORT, log_level="warning")
    server = uvicorn.Server(cfg)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(60):
        if server.started:
            break
        time.sleep(0.1)
    else:
        print("uvicorn did not start")
        return 2

    sig = sign_user_id(SECRET, USER)
    base = f"http://127.0.0.1:{PORT}"
    valid = {
        "Authorization": f"Bearer {TOKEN}",
        "X-User-Id": USER,
        "X-User-Sig": sig,
    }
    checks = [
        ("health exempt", "GET", "/healthz", {}, 200),
        ("no credential", "POST", "/api/v1/ai/ai.summary.generate", {}, 401),
        (
            "wrong credential",
            "POST",
            "/api/v1/ai/ai.summary.generate",
            {"Authorization": "Bearer nope", "X-User-Id": USER, "X-User-Sig": sig},
            401,
        ),
        ("valid call", "POST", "/api/v1/ai/ai.summary.generate", valid, 200),
        ("feature not allowed", "GET", "/api/v1/quota/me", valid, 403),
    ]
    ok = True
    try:
        for name, method, path, headers, expected in checks:
            resp = httpx.request(method, base + path, headers=headers)
            good = resp.status_code == expected
            ok = ok and good
            print(
                f"{'OK  ' if good else 'FAIL'} {name:<20} {method:<5} {path:<34}"
                f" -> {resp.status_code} (want {expected}) {resp.text[:60]}"
            )
    finally:
        server.should_exit = True
        thread.join(timeout=5)
    print("SMOKE", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
