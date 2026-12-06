# 第三方组件声明 (Third-Party Notices)

本仓库包含/依赖以下第三方组件。它们的版权与许可归各自作者所有。

## 1. cJSON（源码随仓库内置）

- 位置：`third_party/cjson/`
- 上游：<https://github.com/DaveGamble/cJSON>
- 许可：**MIT License**（原文如下，与本项目许可证兼容）

```
Copyright (c) 2009-2017 Dave Gamble and cJSON contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

## 2. OpenSSL（外部动态链接，不随仓库分发）

- 版本：OpenSSL 3.x（3.0 起采用 **Apache License 2.0**）
- 上游：<https://www.openssl.org/>
- 许可：Apache License 2.0（副本见 <https://www.openssl.org/source/license.html>）
- 使用方式：`cmaild` 通过 `-lssl -lcrypto` 动态链接，用于全部 TLS 能力
  （SMTPS/POP3S/IMAPS 隐式端口、STARTTLS/STLS 升级、出站机会式 STARTTLS、
  管理台 HTTPS）。
- 归属声明：This product includes software developed by the OpenSSL Project
  for use in the OpenSSL Toolkit (<https://www.openssl.org/>).

以二进制形式分发本项目的编译产物时，请一并保留本声明文件。

## 3. Go 标准库（外部，编译期链接）

- `webapp/`（Go 管理台）仅使用 Go 标准库（`net/http`、`crypto/tls`、
  `html/template`、`embed` 等），`go.mod` 无任何第三方依赖。
- 许可：Go 的 BSD 风格许可（<https://go.dev/LICENSE>）。

## 4. 兼容性说明

上述组件均为宽松许可（MIT / Apache-2.0 / BSD 风格），与本项目采用的
**MIT License**（见 `LICENSE`）完全兼容。
