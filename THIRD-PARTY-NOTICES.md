# Third-Party Notices / 第三方许可与鸣谢

本项目主许可证为 **GNU Affero General Public License v3.0（AGPL-3.0）**，全文见 [`LICENSE`](./LICENSE)。本文件单独列出项目分发中涉及的第三方开源组件及其许可要求，**不修改 `LICENSE` 原文**。

> 二进制分发时需一并附带本文件（BSD 2-Clause 对二进制分发有明确保留声明要求）。

## 1. moodycamel ConcurrentQueue（随源码打包）

- 位置：`3rdparty/concurrentqueue/concurrentqueue.h`
- 用途：AsyncWriteQueue 无锁多生产者多消费者队列
- 许可：**Simplified BSD License（BSD 2-Clause）**，另注明 dual-licensed under Boost Software License
- 版权：Copyright (c) 2013-2020, Cameron Desrochers. All rights reserved.

```text
Simplified BSD license:
Copyright (c) 2013-2020, Cameron Desrochers.
All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

- Redistributions of source code must retain the above copyright notice, this list of
conditions and the following disclaimer.
- Redistributions in binary form must reproduce the above copyright notice, this list of
conditions and the following disclaimer in the documentation and/or other materials
provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE,
EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## 2. SQLite3 Multiple Ciphers 2.8.0（随源码打包）

- 位置：`3rdparty/sqlite3mc/sqlite3mc_amalgamation.c` / `.h`、`sqlite3.h`、`sqlite3ext.h`、`shell3mc_amalgamation.c`、`README.md`
- 用途：sqlite3mc 2.8.0 加密版 SQLite 引擎（SQLite 3.54.1 内核）；页级多 cipher 支持，新库默认 AES-256-GCM-SIV（`aes256gcm` + `aes-256-gcm-siv`，RFC 8452），旧 ChaCha20-Poly1305（`chacha20`）保持兼容读取
- 许可：**MIT License**（SQLite3 Multiple Ciphers 扩展）；所包含的原始 SQLite 内核为 **Public Domain**；amalgamation 内嵌的第三方密码算法组件（含 libaegis、Argon2、ChaCha20/Poly1305/sodium 派生代码、Ascon、AES/Rijndael 等）保留各自 MIT/BSD/CC0/Public Domain 许可头，详见 `sqlite3mc_amalgamation.c` 对应段注释
- 版权：Copyright (c) 2006-2026 Ulrich Telle（SQLite3 Multiple Ciphers）；SQLite 版权声明见 `sqlite3mc_amalgamation.h` 内嵌 SQLite 头

```text
Name:        sqlite3mc.c
Purpose:     Amalgamation of the SQLite3 Multiple Ciphers encryption extension for SQLite
Author:      Ulrich Telle
Copyright:   (c) 2006-2026 Ulrich Telle
License:     MIT
```

MIT 许可全文：<https://opensource.org/licenses/MIT>；原始 SQLite 公共领域声明见 <https://www.sqlite.org/copyright.html> 与 `sqlite3mc_amalgamation.h`。

## 3. OpenSSL（外部依赖，非随仓打包）

- 用途：RSA-4096 OAEP-SHA256、PBKDF2、AES-GCM、随机数与哈希
- 许可：**Apache License 2.0**（OpenSSL 3.x / 4.x）
- 许可全文：<https://www.openssl.org/source/license.html>
- 说明：通过 CMake `find_package(OpenSSL)` 链接系统 OpenSSL；分发二进制时需随附本声明及 OpenSSL 许可文本/链接。

## 4. SymphonyCrypto 运行时（随仓预编译二进制，动态加载）

- 位置：`3rdparty/SymphonyCrypto/windows/SymphonyCrypto.dll`、`3rdparty/SymphonyCrypto/linux/SymphonyCrypto.so`
- 版本：Linux `2.0.6`（内部临时明文缓冲与 `sym_crypto_ctx_destroy` 密钥清理加固；Linux 静态 C++ 运行时与静态 OpenSSL 4.0.2，仅依赖 glibc；`__dso_handle`/`__cxa_finalize` DSO 清理、卸载前 `OPENSSL_cleanup()` 调用及 OpenSSL `master_key` pthread/TLS key 清理补丁，修复重复 `dlopen → 调用 → dlclose` 泄漏）；Windows DLL `2.0.5`（MSVC `/MT` 静态 CRT + 静态 OpenSSL 4.0.x；本轮未重建；Windows 构建仍使用 OpenSSL 4.0.x，存在 TLS/pthread key 泄漏隐患，将在 OpenSSL 4.1.1 全平台升级时一并修复，关联 CR-P0-03）
- 用途：列级加密 AES-256-GCM + HMAC-SHA256（运行时 `LoadLibrary`/`dlopen` 动态加载，零静态链接）
- 授权：与本项目同属 Symphony 生态，按 AGPL-3.0 / 商业双授权分发；如单独分发该预编译模块，需随附对应许可文本。若该二进制另有第三方来源或独立许可，需在此补充其版权与许可声明。

---

<sub>主协议：AGPL-3.0（见 `LICENSE`）；第三方声明见本文件。</sub>
