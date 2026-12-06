# cmail 代码审核报告

**审核日期**：2026-12-06
**审核范围**：`C:/proj/cmail` 全量源码 —— C 守护进程与管理工具（src/ 约 6,900 行）、Go Web 管理台（webapp/main.go 1,597 行）、模板、Makefile、systemd 单元、测试脚本。
**本轮改动**：自上一轮（`0a21ab7`）以来的"重大改动"——新增 `src/spam.c`（外部垃圾邮件分类 API 客户端，449 行）、按用户邮箱配额（`mailbox_quota`，贯穿 config/maildir/smtp/imap/outbound）、连接表从固定数组改为按配置堆分配（`max_conns_total` 至 2048）、Web 管理台大幅扩展（TLS 证书管理弹窗、配额/垃圾邮件配置，+450 行）、IMAP 新增 UID EXPUNGE / NOOP 差异通知 / 命令 trace。
**审核方式**：逐文件人工通读新增与大改模块、核对历史修复存活、对关键疑点做本地最小复现（见 M-1）。

---

## 一、总体评价

本轮的工程重心从协议层转向产品化（配额、垃圾邮件分类、证书一键管理），整体实现保持了项目一贯的水准：新增的配额检查在 SMTP RCPT、IMAP APPEND、IMAP COPY、退信四处均做了落地；Web 端证书管理有 CSRF 防护、`tls.X509KeyPair` 双向校验、原子替换（tmp+rename）、CA 证书自动保护；`validateConfig` 对端口冲突、配额格式、超时范围等校验相当完整；连接表重构为堆分配并按配置夹紧，解决了旧 `g_child[64]` 的隐患。

但本轮引入了一个**确定性的内存安全缺陷**（spam.c 的栈越界读），以及三处低风险遗留（响应文本残缺、超时无下限、调试输出残留）。**未发现远程未认证即可触发的高危问题**——M-1 需要管理员配置较长的 `spam_api_url`，其余均为配置误用或代码卫生问题。

---

## 二、需要修复的问题

### M-1【中】`spam.c` 请求头缓冲区 `hdr[600]` 栈越界读

- **位置**：`src/spam.c:336-343`（`hdr[600]` 定义与 `snprintf` 返回值使用）、`:355-361`（`spam_write_all(..., hdr, (size_t)hl)`）
- **问题**：

  ```c
  char hdr[600];
  int hl = snprintf(hdr, sizeof hdr,
                    "POST %s HTTP/1.1\r\nHost: %s\r\n"
                    "Content-Type: application/json\r\n"
                    "Connection: close\r\nContent-Length: %zu\r\n",
                    path, host, blen);
  ...
  spam_write_all(fd, ssl, hdr, (size_t)hl)   /* hl 可能是真实所需长度，远超 600 */
  ```

  `snprintf` 返回的是"格式化所需的总长度"（不含 NUL），可能大于缓冲区。`path` 来自 `spam_parse_url`，最长 599 字节；`host` 最长 255 字节；固定开销约 93 字节。`spam_api_url` 上限 512 字节，当 URL 接近上限时，`93 + path + host` 会超过 600。此时 `hl > 600`，随后 `spam_write_all(fd, ssl, hdr, hl)` 会**从 600 字节的栈缓冲区读出最多约 950 字节**——越界读 350 字节栈内容并作为 HTTP 请求头发往外部 API。

- **本地复现**（ASan/最小用例，path=599、host=255）：

  ```
  hdr cap=600, snprintf returned hl=950
  hl > cap ? YES -> OOB READ  (write_all would read 950 bytes from a 600-byte buffer)
  overflow by 350 bytes
  ```

- **触发条件**：`spam_filter=1` 且 `spam_api_url` 长度接近 512（例如带较长 API 路径/查询串）。属管理员配置，但其后果是内存安全缺陷（栈信息泄露到 API），不应存在。
- **建议**：把 `hdr` 增大到足以容纳最大 path+host（`char hdr[1024]` 或更大），**并**检查返回值——`if (hl < 0 || (size_t)hl >= sizeof hdr) { ...fail open... }`，不要用可能超界长度调用写函数。`auth[400]` 同理应加 `al >= sizeof auth` 检查（当前密钥上限 256，实测不越界，但模式一致更稳妥）。

### L-1【低】`smtp.c:293` 配额拒绝响应文本残缺

- **位置**：`src/smtp.c:293`
- **问题**：`write_str(fd, "452 4.2.2 Mailbox full (quota \r\n");` —— 右括号与 `exceeded)` 缺失，客户端收到的是畸形行 `452 4.2.2 Mailbox full (quota `。同文件 `:491` 的完整回复是 `"452 4.2.2 Mailbox full (quota exceeded)\r\n"`，可见是复制时漏删的笔误。功能上 452 码正确，不影响投递逻辑，但响应文本不一致会让客户端/日志困惑。
- **建议**：改为 `"452 4.2.2 Mailbox full (quota exceeded)\r\n"`。

### L-2【低】`spam_api_timeout=0` 导致 socket 永不超时

- **位置**：`src/config.c:190`（读取未夹紧）、`src/spam.c:307`（`set_sock_timeouts(fd, cfg->spam_api_timeout)`）、`src/util.c:7-17`
- **问题**：`set_sock_timeouts(fd, 0)` 会设 `SO_RCVTIMEO/SO_SNDTIMEO = {0,0}`，在 Linux 上表示**永不超时**。Web 端 `validateConfig` 把 `spam_api_timeout` 限制在 1–60 秒，但**守护进程的 `config_load` 没有夹紧**——手动编辑 `config.json` 写入 `"spam_api_timeout": 0` 时，若 spam API 已连上却不返回数据，`SSL_read/recv` 会永久阻塞，处理该邮件的 SMTP 子进程被永久占住（占用一个连接槽，直到 systemd 重启）。默认值 5 正常，风险仅在手动误配。
- **建议**：在 `config_load` 读取后夹紧 `if (cfg->spam_api_timeout < 1) cfg->spam_api_timeout = 5;`（上限 60 同理）；或在 `set_sock_timeouts` 内把 `sec<=0` 视作默认 300。

### L-3【低】Web 管理台 `regenCert` 遗留调试输出

- **位置**：`webapp/main.go:1159-1172`（4 处）
- **问题**：`regenCert` 中有四处 `fmt.Fprintln(os.Stderr, "regenCert: ...")`（CA-check issuer/subject、leaf parse err、pair err、cert read err）。这是调试期残留，与早前 M-1/R-7 同类。虽然只在"域名/主机名变更触发重签证书"时执行（低频），但会在正常运维日志里混入原始诊断串，且 `CA-check issuer=... self-signed=...` 明显是临时调试行。
- **建议**：删除这 4 行；如需诊断，用带级别/结构化字段的日志，或仅在真正出错分支保留一句 `log` 级错误。

---

## 三、性能与健壮性备注（非缺陷，建议后续优化）

- **N-1 IMAP `NOOP` 的 O(n²) 差异检测**：`imap.c:2751-2799` 每次 NOOP 都 `maildir_scan_ex` 全扫邮箱，再用双重循环（`nmsgs × nn`）比对。7000 封邮件约 4,900 万次 `strcmp`/次 NOOP。Outlook 类客户端每分钟 NOOP 一次，大邮箱 + 多客户端会带来可观 CPU。建议改用 `base` 的哈希集合或直接比对 uidlist 的 uid 集合（O(n)）。
- **N-2 配额检查的全扫成本**：`maildir_quota_exceeded` / `maildir_deliver` 每次都遍历用户所有文件夹的 `new/`+`cur/` 求总大小（`maildir.c:489-548`）。SMTP 每个本地 RCPT 触发一次（`:285-296`），IMAP `COPY 1:*` 每条消息触发一次。大邮箱 + 批量 COPY 是 O(邮件数²)。建议缓存/增量维护用量，或按文件夹惰性统计。
- **N-3 systemd 资源上限与 `max_conns_total` 不一致**：`systemd/cmail.service` 的 `TasksMax=1024`，但 `validateConfig` 允许 `max_conns_total` 到 2048。配置超过 1024 时 fork 会被 systemd 拒绝（代码会优雅回退：`main.c:430` `pid<0` → release+close），不崩溃，但配置值与实际可用并发不符。建议二者对齐或文档说明。
- **N-4 垃圾邮件分类的同步阻塞与放大**：`spam_classify` 在 SMTP 子进程里同步等待 API（默认 5s）。未认证 MX 会话并发建连可放大对 spam API 的请求量（若 API 按次计费需注意）。受 `max_conn_per_ip`/`max_conns_total` 部分限制。建议评估异步投递或对 API 调用做全局速率限制。
- **N-5 `config.c:161` 的 32 位可移植性**：`1024L * 1024 * 1024 * 1024`（T 单位）在 32 位 `long` 上会溢出为 0（64 位 Linux 正常）。目标平台是 64 位，不影响现状，但若将来支持 32 位需用 `int64` 常量。
- **N-6 退信也受配额限制**：`outbound.c:183` 把 `cfg->mailbox_quota` 传给退信投递。邮箱已满的用户收不到退信/配额告警。建议退信投递豁免配额（或仅按软限制）。

---

## 四、确认良好的部分

- **历史修复全部存活、无回归**：`app_tok` 夹紧（imap.c）、`parse_seqset` 夹紧、`cap_total`、DATA 64KB 行缓冲、`MAX_ACTIVE_CONNS_CAP` 夹紧均抽查在场；`dns.c`/`dkim.c` 本轮未改动，其 DNS 应答校验与 DKIM 单时间戳修复保持有效。
- **连接表重构正确**：`main.c:255` `calloc(g_max_total)`，`:253` 夹紧到 `[1,2048]`，`:420` 在 `g_child_n >= g_max_total` 时拒绝——替代了旧固定数组，消除了越界。
- **配额落地完整且 fail 语义正确**：SMTP RCPT 预检（452）、DATA 后 `maildir_deliver` 返回 `-2`（452）、IMAP APPEND（`NO Mailbox is full`）、IMAP COPY（跳过超限项）；`maildir_deliver` 的配额闸门返回 `-2` 而非常规 `-1`，调用方区分处理。
- **Web 证书管理安全**：`/config/cert` 有 CSRF 校验、`tls.X509KeyPair` 校验证书/私钥匹配、`os.WriteFile` 权限 0644/0600、tmp+rename 原子替换 + `.bak` 审计、CA 签发证书不自动覆盖；日志写入 `r.RemoteAddr` 便于审计。
- **配置表单防护**：`applyConfigForm` 强制 `POP3Port/IMAPPort=0`（防伪造请求）；`validateConfig` 校验端口冲突、`spam_api_url` 前缀、`spam_api_timeout` 1–60、`mailbox_quota` 格式（`parseQuotaBytes` 带溢出检查）、`max_conns_total` 1–2048 等。
- **无命令注入 / XSS / 会话问题**：`exec.Command` 全程用参数数组（无 shell）；模板仅对 `CSRF` 字段用 `template.HTML`（值由 `randomHex` 生成）；`validUsername` 用正则 + 拒绝 `..`。
- **spam.c 其他资源管理正确**：cJSON 树、`body`、`SSL*`/`SSL_CTX*`、`Buf resp` 在所有分支（URL 解析失败、连接失败、TLS 失败、写失败、解析失败）均正确释放；响应读取限 1MB，防超大应答。

---

## 五、修复优先级

| 优先级 | 项 | 说明 |
|--------|-----|------|
| 立即 | **M-1** | 栈越界读，约 3 行代码（增大缓冲 + 检查返回值），并加一致性检查到 `auth` |
| 短期 | L-1 | 一行文本修正 |
| 短期 | L-2 | `config_load` 加一行夹紧 |
| 短期 | L-3 | 删除 4 行调试输出 |
| 择期 | N-1 / N-2 | 大邮箱性能，视实际负载评估 |

**建议补充的回归测试**：① `spam_api_url` 取 511 字符时 `spam_classify` 不越界（ASan 下跑一次真实分类请求）；② `spam_api_timeout:0` 的 config 能正常启动且分类有界超时；③ IMAP `NOOP` 在 1000+ 封邮箱上的耗时基线。

---

## 附：审核说明

本地为 Windows/MinGW 环境，未在 rj103 上做动态流量测试；结论基于静态通读 + 对 M-1 的本地最小复现（ASan）。历史修复存活为抽样 grep 核对。报告未覆盖 README/LICENSE/THIRD-PARTY-NOTICES 等纯文档改动。
