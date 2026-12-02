"""测试辅助：组鉴权请求头."""


def auth_headers(token: str, user_id: str, sig: str) -> dict[str, str]:
    """组一请求头，签名与 id 由调用方给定（好构造篡改用例）."""
    return {
        "Authorization": f"Bearer {token}",
        "X-User-Id": user_id,
        "X-User-Sig": sig,
    }
