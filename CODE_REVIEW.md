# cmail 代码审核报告（精简版 — 仅列待修项）

**审核日期**：2026-12-04（第七轮复审 + 备注落实核对 + 内存泄露专项检查）
**审核方式**：逐项核对第六轮报告 R-1~R-8 的修复情况 + 备注三条的落实情况 + 全局扫描新引入问题；另对全部 50 个堆分配点（`malloc/calloc/realloc/strdup`）逐一核对释放路径。

---

## 内存泄露专项检查（2026-12-04）

**结论：发现并修复 1 处低风险泄露，其余全部干净。**

### 唯一发现：`maildir_scan_ex` 锁失败路径泄漏 `msgs`（已修复）

- **位置**：`src/maildir.c:665-676`
- **问题**：`uidlist_lock()` 失败的错误分支只 `free(kw)` 就 `return -1`，但 pass-1/pass-2 已经构建好的 `msgs` 消息数组没有释放。
- **影响**：低。架构是 fork-per-connection，泄露只在**单连接内、且锁持续失败**（如文件系统异常）时随 SELECT/STATUS 次数累积，连接结束进程退出即回收。正常路径不受影响。
- **修复**：错误分支补一行 `free(msgs)`（已提交）。

### 核对干净的部分（逐类检查）

| 类别 | 检查结果 |
|------|----------|
| `Buf` 增长缓冲（util.c `buf_append/buf_free`） | 所有使用点（smtp DATA、imap 命令、outbound 队列/退信、dkim、auth 重写、kw_save）错误路径均 `buf_free`，无遗漏 |
| realloc 失败处理 | 全部采用「新指针判空才覆盖」写法：`push_item`/`CopyItem`/`kw_load`/`kw_assign`/`uidlist`/`maildir_scan`/`mime`/`dkim canon_body`（R-8 已修）——失败保留旧指针，无覆盖泄漏 |
| dkim.c OpenSSL 资源 | `EVP_PKEY`/`BIO`/`EVP_MD_CTX`/`EVP_PKEY_CTX`/`OPENSSL_free(der)` 全部经 `done:` 标签或直接释放，无分支遗漏 |
| outbound.c 投递循环 | `msg` 在成功、永久失败（bounce）、临时失败、48h 放弃四条出口全部 `free`；`qfile_read` 失败路径 `free(msg)`；`SSL_free`/`SSL_CTX_free`/`close` 全覆盖 |
| IMAP 会话状态 | `Sess.msgs` 在 SELECT 重扫（2119）、UNSELECT（2315）、CLOSE（2359）、会话退出（2774）四处均 `maildir_free_msgs`；SEARCH 逐消息 `cache` 每轮 `free`；`SearchKey` 递归 `search_free`，解析失败分支全部覆盖 |
| MIME 树 | `mime_free` 递归释放 children/child；`mime_new` 失败自释放 |
| POP3 状态 | `s.msgs`/`s.delmask` 会话结束释放 |
| auth/config | `users_rewrite` 的 replacement、`config_load` 的 content/cJSON 根、`config_save` 的 pretty JSON 全部释放 |
| 常驻进程 | 父守护进程（main.c）、authfail.c、dns.c、cmailctl.c **零堆分配**（全静态/栈），常驻面无泄漏可能 |
| RBuf | 固定 8KB 内嵌缓冲，无堆 |

**建议**：下次跑 `make asan` + `tests/asan_run.sh` 时 LeakSanitizer 会顺带回归验证此修复。

---

## 复审结论（前次）

**第六轮报告的 8 项发现（3 高危 / 3 中危 / 2 低危）全部正确修复；三条备注也已全部落实，经核实全部属实。**

### 备注落实核对（本轮重点）

1. **R-1/R-2 回归测试 ✅ 已落实** — 新增 `tests/test_relay_regress.py`，自建实例（TLS 1465/1995/1993）覆盖两个场景：
   - R-1：认证会话连发 40 个外部 RCPT，断言恰好前 32 个被接受、其余 8 个收到 `452`，且 daemon 存活；
   - R-2：`config.json` 写入 `max_conns_total: 4096`（远超 64 槽表），断言 daemon 正常启动并服务。

2. **DKIM 端到端验签测试 ✅ 已落实** — 新增 `tests/test_dkim_verify.py`：走生产签名路径（enqueue → DKIM-Signature 头），用独立实现 **dkimpy** 对签发邮件验签（本地公钥作 `dnsfunc` 提供 TXT 记录），完整覆盖 relaxed/relaxed 规范化、头选择、bh/b 计算、RSA-SHA256——R-4 类跨秒/字节漂移问题必然在此失败；dkimpy 缺失时干净跳过。另附带 `tests/r5_web_save_test.py` 验证 Web 保存配置后 `dkim_selector`/`dkim_key` 存活（R-5 回归）。

3. **Makefile 加固 flags ✅ 属实** — `CFLAGS` 已加入 `-fstack-protector-strong -D_FORTIFY_SOURCE=2`（带 N-1 hardening 注释）。核对无误：
   - `-D_FORTIFY_SOURCE=2` 需要开启优化才生效，`-O2` 同时存在，组合有效；
   - `asan` 目标通过 `make CFLAGS="$(ASAN_CFLAGS)"` 覆盖默认 CFLAGS，sanitizer 构建不含加固 flags——这是正确做法（避免与 ASan 冲突、保持泄漏检测干净）；
   - `?=` 写法保留了命令行覆盖能力，无副作用。

### 第六轮 8 项修复（上轮已确认，简述）

| 编号 | 问题 | 状态 |
|------|------|------|
| R-1【高】 | `rcpts_ext[32]` 越界写（`smtp.c`） | ✅ `next >= SMTP_MAX_RCPT` 检查 + 452 |
| R-2【高】 | `g_child[64]` 与配置 4096 不一致越界（`main.c`） | ✅ 启动时夹紧到表容量 |
| R-3【高】 | DNS 应答可伪造（MX 投毒） | ✅ QR/来源/question 回显 + urandom ID |
| R-4【中】 | DKIM 时间戳双取跨秒验签失败 | ✅ 单次 `time(NULL)` 共用 |
| R-5【中】 | Web 保存配置抹除 DKIM 字段 | ✅ `Config` 补字段全量回写 |
| R-6【中】 | DNS question 解析无边界 | ✅ `off+4 > mlen` 先检查 |
| R-7【低】 | `mime.c` 遗留调试输出 | ✅ 已删 |
| R-8【低】 | `canon_body` OOM 覆盖旧指针 | ✅ 失败保留旧指针正确释放 |

### 全局扫描

`src/*.c`、`webapp/main.go` 无调试残留 / TODO / FIXME；前五轮全部修复点抽查存活、无回归。

---

## 最终结论

**待修项清零，审核通过。** 三个高危（远程可达的栈溢出 ×2、MX 投毒面）均已修复并有回归测试锚定；备注测试与编译加固全部落实且实现正确。
