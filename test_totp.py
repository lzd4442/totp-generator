#!/usr/bin/env python3
"""RFC 6238 官方测试向量验证

用法: python test_totp.py
"""
import base64
import sys

import totp

# RFC 6238 Appendix B: secret = "12345678901234567890" (ASCII)
SECRET = base64.b32encode(b"12345678901234567890").decode()

# (Unix 时间戳, 期望的 8 位验证码)
VECTORS = [
    (59, "94287082"),
    (1111111109, "07081804"),
    (1111111111, "14050471"),
    (1234567890, "89005924"),
    (2000000000, "69279037"),
]


def main() -> int:
    failures = 0

    print("RFC 6238 · SHA1 · 8 digits")
    print("-" * 46)
    for ts, expected in VECTORS:
        got = totp.get_totp(SECRET, 30, 8, "SHA1", at_time=ts)
        ok = got == expected
        failures += not ok
        mark = "✅" if ok else "❌"
        print(f"{mark} t={ts:<12} expected={expected} got={got}")

    print()
    print("RFC 6238 · SHA1 · 6 digits (截断后 6 位)")
    print("-" * 46)
    for ts, expected in VECTORS:
        expected6 = expected[-6:]
        got = totp.get_totp(SECRET, 30, 6, "SHA1", at_time=ts)
        ok = got == expected6
        failures += not ok
        mark = "✅" if ok else "❌"
        print(f"{mark} t={ts:<12} expected={expected6} got={got}")

    print()
    if failures:
        print(f"❌ {failures} 个用例失败")
        return 1
    print("✅ 全部测试向量通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
