# cmail 代码审核报告（精简版 — 仅列待修项）

**审核日期**：2026-12-04
**审核对象**：最后一次 git 提交 `8222cd7e63c80692d63e0ac64e90759121663ae6`（`greylisting: strict-tuple greylist for inbound MX traffic`）
**审核范围**：提交内全部 11 个文件，重点审查新增 `src/greylist.c`（306 行）、SMTP 接入、cmailctl 管理命令、配置/Web 字段、测试与部署脚本。
**审核方式**：逐行静态审读 + 调用链/默认配置/测试套件交叉核对。

---

## 总体结论

**发现 1 项高危、3 项中危、2 项低危，共 6 项待修。** 灰名单的整体设计（严格三元组、/24 匹配、最小重试间隔、原子写、fcntl 锁、认证绕过）思路正确，但**表满与 I/O 失败路径违反了注释中承诺的 fail-open 语义**，其中表满问题可被未认证远程攻击者利用，造成新发件人邮件被永久 450。

前七轮遗留问题均已修复；本次为新增功能审核。内存泄露专项：`greylist.c` 无堆泄露（`static GlEnt` 表 + `Buf` 在 `greylist_list` 末尾交还调用方释放）。

---

## 高危

### G-1【高】表满后新元组被永久 450，且未认证攻击者可主动填表

- **位置**：`src/greylist.c:194-206`
- **问题**：`GL_MAX_ENTRIES=2048`。当表满且元组未知时，代码跳过记录，却仍执行 `accept = 0`。由于新元组永远没有进入表中的机会，之后所有新发件人/新收件人组合都会持续收到 450，直到旧条目到期。
- **攻击面**：灰名单在**未认证 MX 会话的 RCPT 阶段**触发（`smtp.c:279-293`）。攻击者无需账号，只需用不同 `MAIL FROM`/`RCPT TO` 组合发送 2048 次 RCPT 即可填满全局表；每次写入还触发全表重写（平均约 1 MB，累计约 GB 级磁盘 I/O），同时占用全局锁。
- **与注释矛盾**：源码注释写着 `table full: fail open, no record`，实际却是 fail closed。
- **建议**：表满时至少 `accept = 1`（无法记录则放行）；更稳妥的做法是加 LRU/淘汰策略，并对未认证 RCPT 增加每 IP 建表速率限制。补一条「预填 2048 条后新元组应 250」的回归测试。

---

## 中危

### G-2【中】I/O 失败未按承诺 fail-open，可能把临时故障变成持续退信

- **位置**：`src/greylist.c:81-86`、`:204`、`:210`、`:217`、`:257`、`:270`
- **问题**：
  1. `gl_load()` 对 `fopen()` 的任何失败都 `return 0`，调用方无法区分「文件不存在（首次运行，正常）」与「权限/磁盘/I/O 错误」；
  2. 所有 `gl_save()` 调用都忽略返回值。
- **后果**：磁盘满、权限异常、`EMFILE` 等情况下，未知元组记录失败，但 `greylist_check()` 仍返回 0（450）。由于记录没有落盘，MTA 每次重试都会再次失败，形成持续数天的退信，直到 I/O 恢复——与文件头「any I/O problem fails OPEN」的承诺相反。
- **建议**：`gl_load` 仅在 `ENOENT` 时返回空表，其余错误返回 -1；`greylist_check` 在 load/save 失败时返回 1；`greylist_allow` 应将保存失败上抛。

### G-3【中】白名单 keep-alive 分支不可达，`last` 永不刷新

- **位置**：`src/greylist.c:97-99`、`:207-211`
- **问题**：`gl_load()` 已把 `now - last >= GL_PASS_TTL` 的条目删除；因此加载后 `passed` 分支里的 `now - last > GL_PASS_TTL` **永远为假**。`last` 只在转正/手动 allow 时写入，正常使用不会刷新。
- **后果**：白名单实际是「转正后固定 60 天过期」，而不是注释/README 所说的「60 天未使用才过期」。高频合法发件人每 60 天会被重新灰名单一次。
- **建议**：每次命中白名单都更新 `last`（可节流，如每天最多写一次），并相应调整 load 的裁剪条件；补一条「模拟 59 天后再次命中，条目不过期」的测试。

### G-4【中】默认开启灰名单导致主测试套件与部署脚本回归

- **位置**：`src/config.c:66`、`tests/test_suite.py:169-171`、`tests/stdlib_clients.py:53-56`、`scripts/deploy.sh:52-56`、`Makefile:42-43`
- **问题**：`config_defaults()` 默认 `greylist=1`，仓库 `config.json` 又没有该字段，因此使用默认配置时：
  - `test_suite.py` 首次未认证 `RCPT TO:<alice>` 期望 250，实际得到 450；
  - `stdlib_clients.py` 的 `smtplib.send_message()` 同样未认证，会被 450 拒绝；
  - `make test` 和 `scripts/deploy.sh` 部署后自检都会失败。
- **本次提交只修正了** `tests/asan_run.sh` 与 `tests/test_hardening.py`，遗漏了上述入口。
- **建议**：测试实例配置统一显式设置 `greylist=0`（协议套件不应依赖灰名单状态），或让测试客户端先认证；部署脚本若保留默认开启，应同步调整自检流程。

---

## 低危

### G-5【低】`greylist_clear` 未加锁，可能被并发写入「复活」

- **位置**：`src/greylist.c:275-280`
- **问题**：`greylist_clear()` 直接 `unlink(p.tbl)`，不获取 `greylist.lock`。若另一进程已持锁并正在 `gl_save()`，clear 删除旧文件后，该进程仍可 `rename(tmp, path)`，导致刚清空的表重新出现。
- **建议**：clear 也通过 `gl_lock`/`gl_unlock` 包住 `unlink`，与所有写路径串行化。

### G-6【低】`greylist allow` 保存失败或表满时仍向操作员报告成功

- **位置**：`src/greylist.c:231-273`、`src/cmailctl.c` 新增 `greylist allow` 分支
- **问题**：`greylist_allow()` 返回 `void` 且忽略 `gl_save()`；表满时也静默跳过。cmailctl 无条件 `printf("allowed\n")`，误导操作员。
- **建议**：改为返回 `int`，cmailctl 仅在返回 0 时打印成功，否则打印错误并非零退出。

---

## 设计说明（非缺陷，建议明确文档）

- **空 `MAIL FROM` 完全绕过灰名单**（`greylist.c:162-164`）：所有 null reverse-path 邮件（含退信）直接放行。这是常见的可用性取舍，但也意味着垃圾发送者可用空发件人绕过灰名单；建议在 README 明确该策略，或仅为合法 DSN 场景保留例外。
- **测试覆盖缺口**：`test_greylist.py` 的 10 个检查未覆盖表满、I/O 失败、60 天过期/keep-alive、clear 并发。建议随 G-1/G-2/G-3/G-5 一并补齐。

---

## 修复优先级

1. **立即**：G-1（表满 fail-open + 建表速率限制）、G-2（I/O fail-open）；
2. **短期**：G-3（白名单续期）、G-4（测试/部署回归）；
3. **择期**：G-5、G-6。
