#!/usr/bin/env python3
"""
EnteAuth-style TOTP Generator - 即开即用版
无需账号，本地存储，支持 otpauth:// URI 导入
"""
import sys
import json
import time
import base64
import hashlib
import hmac
import struct
import urllib.parse
import hashlib
import os
import math

# ===================== 存储 =====================
DATA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "totp_data.json")

def load_accounts():
    if os.path.exists(DATA_FILE):
        with open(DATA_FILE, "r") as f:
            return json.load(f)
    return []

def save_accounts(accounts):
    with open(DATA_FILE, "w") as f:
        json.dump(accounts, f, indent=2)

# ===================== TOTP 算法 =====================
def base32_decode(secret):
    """Base32 解码（标准 RFC 4648）"""
    # 清理：移除空格、转大写、补齐 =
    secret = secret.upper().replace(" ", "").replace("-", "")
    padding = (8 - len(secret) % 8) % 8
    secret += "=" * padding
    return base64.b32decode(secret, casefold=True)

def get_hotp(secret, counter, digits=6):
    """HMAC-Based One-Time Password (RFC 4226)

    digits: 验证码位数，常见为 6 或 8
    """
    msg = struct.pack(">Q", counter)
    hmac_hash = hmac.new(secret, msg, hashlib.sha1).digest()
    offset = hmac_hash[-1] & 0x0F
    code = struct.unpack(">I", hmac_hash[offset:offset+4])[0] & 0x7FFFFFFF
    return code % (10 ** digits)

def get_totp(secret, time_step=30, digits=6, algo="SHA1", at_time=None):
    """Time-based OTP (RFC 6238)

    at_time: 可选的 Unix 时间戳，用于测试；默认使用当前时间
    """
    counter = (int(at_time) if at_time is not None else int(time.time())) // time_step
    secret_bytes = base32_decode(secret)
    code = get_hotp(secret_bytes, counter, digits)
    return str(code).zfill(digits)

def parse_otpauth(uri):
    """解析 otpauth:// URI"""
    if not uri.startswith("otpauth://totp/"):
        raise ValueError("不是有效的 otpauth:// URI")
    
    parsed = urllib.parse.urlparse(uri)
    path = urllib.parse.unquote(parsed.path.lstrip("/"))
    
    params = urllib.parse.parse_qs(parsed.query)
    
    # issuer 可以放 path 里也可以放参数里
    issuer = params.get("issuer", [""])[0]
    if not issuer and "/" in path:
        issuer, account = path.split("/", 1)
    else:
        account = path
    
    secret = params.get("secret", [None])[0]
    if not secret:
        raise ValueError("缺少 secret 参数")
    
    # 提取参数
    algorithm = params.get("algorithm", ["SHA1"])[0].upper()
    digits = int(params.get("digits", ["6"])[0])
    period = int(params.get("period", ["30"])[0])
    
    return {
        "issuer": issuer,
        "account": account,
        "secret": secret.upper().replace(" ", ""),
        "algorithm": algorithm,
        "digits": digits,
        "period": period
    }

# ===================== 展示 =====================
def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')

def show_all_codes(accounts):
    clear_screen()
    print("=" * 55)
    print("    ⚡ TOTP 代码生成器")
    print("=" * 55)
    
    if not accounts:
        print("  还没有账号，按 [A] 添加")
        print()
        return
    
    # 计算最宽的 issuer + account
    max_len = max(len(f"{a['issuer']}:{a['account']}") for a in accounts) if accounts else 20
    
    print()
    remaining = 30 - (int(time.time()) % 30)
    
    for i, acc in enumerate(accounts):
        label = f"{acc['issuer']}:{acc['account']}"
        
        # 生成代码
        try:
            code = get_totp(acc["secret"], acc.get("period", 30), acc.get("digits", 6), acc.get("algorithm", "SHA1"))
        except Exception as e:
            code = f"错误: {e}"
        
        # 格式化代码 123 456
        if len(code) == 6:
            display_code = f"{code[:3]} {code[3:]}"
        else:
            display_code = code
        
        # 进度条
        period = acc.get("period", 30)
        elapsed = period - remaining
        filled = int(20 * elapsed / period)
        bar = "█" * filled + "░" * (20 - filled)
        
        print(f"  [{i+1}] {label:<{max_len}}  {display_code}  [{bar}] {remaining}s")
    
    print()
    print(f"  剩余 {remaining}s 刷新 | [A]添加 [Q]退出 [D]删除 [R]刷新")
    print()

def format_code(code):
    if len(code) == 6:
        return f"{code[:3]} {code[3:]}"
    return code

# ===================== 交互操作 =====================
def add_account_interactive(accounts):
    clear_screen()
    print("=" * 55)
    print("    添加新账号")
    print("=" * 55)
    print()
    
    print("选择添加方式：")
    print("  [1] 手动输入（issuer / account / secret）")
    print("  [2] 粘贴 otpauth:// URI")
    print("  [0] 返回")
    print()
    
    choice = input("> ").strip()
    
    if choice == "1":
        print()
        issuer = input("Issuer（如 GitHub、Google）: ").strip()
        account = input("Account（如邮箱/用户名）: ").strip()
        secret = input("Secret Key（Base32）: ").strip().upper().replace(" ", "")
        
        if not secret:
            print("❌ Secret 不能为空")
            input("按回车继续...")
            return accounts
        
        accounts.append({
            "issuer": issuer,
            "account": account,
            "secret": secret,
            "algorithm": "SHA1",
            "digits": 6,
            "period": 30
        })
        save_accounts(accounts)
        print(f"✅ 已添加: {issuer}:{account}")
        input("按回车继续...")
        
    elif choice == "2":
        print()
        print("粘贴 otpauth:// URI（直接回车返回）:")
        uri = input("> ").strip()
        if not uri:
            return accounts
        
        try:
            parsed = parse_otpauth(uri)
            accounts.append(parsed)
            save_accounts(accounts)
            print(f"✅ 已添加: {parsed['issuer']}:{parsed['account']}")
        except Exception as e:
            print(f"❌ 解析失败: {e}")
        input("按回车继续...")
    
    return accounts

def delete_account(accounts):
    show_all_codes(accounts)
    print("输入要删除的编号（多个用逗号分隔，如 1,3）:")
    idx_str = input("> ").strip()
    try:
        indices = [int(x.strip()) - 1 for x in idx_str.split(",")]
        indices.sort(reverse=True)
        for i in indices:
            if 0 <= i < len(accounts):
                removed = accounts.pop(i)
                print(f"🗑️  已删除: {removed['issuer']}:{removed['account']}")
        save_accounts(accounts)
    except:
        print("❌ 无效输入")
    input("按回车继续...")
    return accounts

def export_qr_uri(accounts):
    """导出 otpauth:// URI"""
    show_all_codes(accounts)
    print("输入要导出的账号编号（0=全部）:")
    idx_str = input("> ").strip()
    try:
        idx = int(idx_str) - 1
        if idx == -1:
            for acc in accounts:
                uri = build_otpauth(acc)
                print(f"\n{acc['issuer']}:{acc['account']}")
                print(uri)
        elif 0 <= idx < len(accounts):
            uri = build_otpauth(accounts[idx])
            print(f"\n{accounts[idx]['issuer']}:{accounts[idx]['account']}")
            print(uri)
    except:
        print("❌ 无效输入")
    print()
    input("按回车继续...")
    return accounts

def build_otpauth(acc):
    issuer = urllib.parse.quote(acc["issuer"])
    account = urllib.parse.quote(acc["account"])
    secret = acc["secret"]
    algo = acc.get("algorithm", "SHA1")
    digits = acc.get("digits", 6)
    period = acc.get("period", 30)
    return f"otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}&algorithm={algo}&digits={digits}&period={period}"

# ===================== 主循环 =====================
def main_loop():
    accounts = load_accounts()
    
    print("加载了 %d 个账号" % len(accounts))
    time.sleep(0.5)
    
    while True:
        show_all_codes(accounts)
        key = input("> ").strip().lower()
        
        if key == "q":
            print("👋 再见！")
            break
        elif key == "a":
            accounts = add_account_interactive(accounts)
        elif key == "d":
            accounts = delete_account(accounts)
        elif key == "r":
            continue  # 刷新显示
        elif key == "e":
            accounts = export_qr_uri(accounts)
        elif key == "?" or key == "h":
            clear_screen()
            print("快捷键:")
            print("  A - 添加账号")
            print("  D - 删除账号")
            print("  E - 导出 otpauth URI")
            print("  R - 刷新")
            print("  Q - 退出")
            input("\n按回车继续...")

if __name__ == "__main__":
    main_loop()
