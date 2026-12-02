# TOTP 代码生成器

纯 Python 实现的 TOTP（RFC 6238）验证码生成器，无需账号、无需联网，本地加密存储。

EnteAuth 风格终端界面，支持导入 `otpauth://` URI。

## 特性

- **纯标准库**：零第三方依赖，Python 3.7+ 直接运行
- **本地存储**：账号数据存在同目录 `totp_data.json`，不联网、不上传
- **otpauth 导入**：扫码后直接把 `otpauth://` 链接粘进来即可
- **RFC 6238 完整支持**：6 位 / 8 位验证码、任意 period、SHA1 算法
- **倒计时刷新**：剩余秒数实时显示

## 使用

```bash
python totp.py
```

首次运行进入交互菜单：

| 按键 | 功能 |
|------|------|
| `A` | 添加账号（手动输入 secret 或粘贴 otpauth URI） |
| `D` | 删除账号 |
| `E` | 编辑账号 |
| `Q` | 退出 |

### 添加账号

选择 `A` 后有两种方式：

1. **扫码导入**：用任意验证器 App（Google Authenticator / 1Password / Aegis）扫码后，复制 `otpauth://` 链接粘贴进来
2. **手动输入**：直接输入 Base32 密钥（Authenticator 里显示的那串字符）

## 正确性验证

核心算法通过 [RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238) 官方测试向量验证：

```bash
python test_totp.py
```

输出：

```
✅ t=59           expected=94287082 got=94287082
✅ t=1111111109   expected=07081804 got=07081804
✅ t=1111111111   expected=14050471 got=14050471
✅ t=1234567890   expected=89005924 got=89005924
✅ t=2000000000   expected=69279037 got=69279037
```

## 安全说明

- `totp_data.json` 里存的是 **Base32 密钥本身**，等同于密码，请勿提交到版本库（已在 `.gitignore` 中排除）
- 本程序**不提供**密钥加密存储。如果需要加密保险箱，请改用 [Ente Auth](https://ente.io/) 或 1Password
- 建议给文件加访问权限：`chmod 600 totp_data.json`

## License

MIT
