# cmail 代码审核报告（精简版 — 仅列待修项）

**审核日期**：2026-12-06
**审核对象**：`21df331`（修复 M-1/L-1/L-2/L-3 + N-6，测试套件 hygiene）及其前序 quota 后缀提交
**审核方式**：逐项核对修复代码 + 对新增 case H/I 做独立 mutation 验证。

---

## 复审结论

**M-1/L-1/L-2/L-3 代码修复全部正确到位，N-3/N-6 附带处理，历史修复无回归。仅剩 1 项测试缺陷待修（case I 伪通过）。**

| 项 | 状态 | 核对要点 |
|---|---|---|
| M-1 `spam.c` 头缓冲 | 已修复 | `hdr[600]`→`hdr[1024]`，`hl<0 \|\| hl>=sizeof hdr` 即 fail-open 并完整释放 SSL/CTX/fd/body；`auth[400]` 的 `al` 同步加检 |
| L-1 `smtp.c:293` | 已修复 | 响应补全为 `452 4.2.2 Mailbox full (quota exceeded)\r\n` |
| L-2 `spam_api_timeout` | 已修复 | `config.c:194-197` 夹紧 `[1,60]`，0→5；case H 实测锚定 |
| L-3 `regenCert` 调试输出 | 已修复 | 4 处 `fmt.Fprintln` 删除，空分支保留语义（证书不可读按自签名重签） |
| N-6 退信受配额限制 | 已修复 | `outbound.c:183` 退信投递传 quota=0 豁免 |
| N-3 文档化 | 已修复 | README 补 `TasksMax=1024` vs `max_conns_total` 说明 |

全局扫描无遗留调试输出、无 TODO/FIXME；前几轮关键修复（`app_tok`、`cap_total`、DNS 应答校验、DKIM 单时间戳、连接表夹紧）抽查存活。

---

## 待修项（1 项）

### T-1【中｜测试有效性】`test_spam_filter.sh` case I 是伪通过，锚定不住 M-1

- **位置**：`tests/test_spam_filter.sh:183-202`
- **问题**：case I 用 `'http://127.0.0.1:18081/' + 489 个 a`（共 512 字符，被 `cfg_str` 截到 511）想触发 M-1 的 `hdr[600]` 越界。但按 `spam_parse_url` 的实际解析，存入 511 字符后 `host="127.0.0.1"`（9）、`path` 489，`blen≈70`（2 位），`hdr` 实际长度只有 **593 字节 < 600**——**修复前也不越界**。case I 在修复前后都通过，无法杀死 M-1 变异体。
- **独立 mutation 验证**（纯 Python 复刻 `spam_parse_url` + `snprintf` 长度计算）：

  | 实现 | case I 结果 |
  |---|---|
  | 修复前 `hdr[600]` | PASS（hl=593，未越界） |
  | 修复后 `hdr[1024]` | PASS |
  | **区分度** | **伪通过 — 两版本都 PASS** |

  对照 case H（L-2）：修复后 PASS、未夹紧 FAIL，能杀死变异体——两条测试质量不一致。

- **重要更正**：上一轮报告称 M-1"越界读约 350 字节"是高估。两个变量 `host`+`path` 之和受 `spam_api_url[512]` 约束（≤约 504 字符），不可能同时取 `path=599`、`host=255`。真实上界：`hdr ≈ 93 + (host+path) + len(blen)`，最长约 **600～606 字节**。触发越界需要极短主机名（如 1 字符 `h`）+ path 撑满 503 + 邮件正文 ≥100 KB（`Content-Length` 达 6 位），越界量仅 3～6 字节。**M-1 的修复仍应保留**（正确且具有防御价值），但其严重性应从中危下调为低危的配置极端场景。
- **建议（二选一）**：
  1. **ASan 锚定（推荐）**：`make asan` 下加一条极端用例——`spam_api_url="http://h/" + 502 个 a`、正文 ≥100 KB。修复前 ASan 报 `stack-buffer-overflow`，修复后干净通过。
  2. **边界日志锚定**：构造使修复后 `hl` 接近但未达 1024 的输入，断言分类正常；同时单测 `hl >= sizeof hdr` 分支可达性（当前该分支因 1024 缓冲实际不可达，属纯防御代码）。

---

## 附：审核说明

本地为 Windows/MinGW 环境，未做 Linux 端到端实测；结论基于静态核对 + 独立 mutation 逻辑验证。实际测试在 rj103 上执行，实测结果以部署环境为准。本轮未发现新的代码缺陷，唯一待修项为回归测试有效性问题。
