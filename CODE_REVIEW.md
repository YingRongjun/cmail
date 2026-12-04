# cmail 代码审核报告（精简版 — 仅列待修项）

**审核日期**：2026-12-04（灰名单 review-9 修复复审 + 备注落实核对）
**审核对象**：`7f22b73`（M-1/M-2/L-1/L-2 修复）、`2f0d023`（文档）、`100d999`（测试隔离 + clear 报错）、`0a21ab7`（拒绝 root 运行 + 4c/8b 测试加固）
**审核方式**：逐项核对四项修复 + 新提交 diff 审查 + 对曾"伪通过"的 4d/4e 及新 4c 做独立 mutation 验证。

---

## 复审结论

**无待修项，审核通过。** 上一轮的 2 中 / 2 低全部正确修复；上轮两条备注均已落实——4c 伪通过问题已通过"拒绝 root + 改用未见元组 + root 下 skip"彻底修复，部署环境实测不再存疑。曾被指出为伪通过的 4d/4e，经独立 mutation 验证确认已真正锚定修复逻辑。

---

## 逐项核对（均已修复）

### M-1【已修复】`gl_save()` 失败仍回 450

`src/greylist.c` 四处 `gl_save()` 返回值现已全部纳入判断：

- `:228` 白名单刷新失败 → 只记日志，邮件照常放行（accept 保持默认 1）；
- `:239` 转正写盘失败 → 记日志，accept=1（邮件放行，但 promotion 不持久化，注释已注明 "will re-greylist"）；
- `:277` / `:287` 表满淘汰、新元组写入 → `recorded = (gl_save(...) == 0)`，`accept = recorded ? 0 : 1`，写盘失败即 fail-open；
- `:126-129` `gl_load` 的 `fgets` 循环后补了 `ferror(f)` 检查，半读表（磁盘错误）判为加载失败。

`greylist_allow` 的 `:333/:347/:363` 三处 `gl_save()` 原本就上抛返回值，无需改动。完整 fail-open 闭环成立。

### M-2【已修复】4d/4e 两条测试伪通过

- **4d**（`:150`）：改为 `lines[i] = " ".join(parts)`，59 天前的 `last` 种子真正写回文件；
- **4e**（`:175`）：改为 `out.append(" ".join(parts))`，所有行保留、仅 `last` 改为 61 天前；并新增 `check("aged table written back non-empty", len(out) > 0)` 防止再次写回空表。

**独立 mutation 验证**（我另用纯 Python 复刻 `gl_load` 裁剪 + `greylist_check` 刷新逻辑，在正确/变异三种实现下跑 4d/4e 断言）：

| 实现 | 4d（59 天保留 + keep-alive 刷新） | 4e（61 天过期 → 450） |
|------|------|------|
| 正确（裁剪 + 刷新） | ok=True，refreshed=1 | ok=True，code=450 |
| 变异：去掉刷新 | **ok=False，refreshed=0** | ok=True |
| 变异：去掉过期裁剪 | ok=True | **ok=False，code=250** |

两条测试分别能杀死对应的变异体，不再伪通过，G-3/L-2 的修复现已被有效锚定。

### L-1【已修复】`greylist_clear` 锁失败竞态

`greylist.c:377-385` 锁失败时直接 `return -1`，不再无条件 `unlink`；签名 `void` → `int`（`common.h:339` 同步）；`cmailctl.c:235-245` 检查返回值，失败时打印 `table NOT cleared` 并返回 1。测试 8b（`:248-255`）用 `chmod 000` 制造锁不可用，断言 rc=1 且表仍在。

### L-2【已修复】白名单命中全表重写

`greylist.c:226` 加 `if (now - ents[hit].last >= 86400)` 节流，每条白名单最多每天写盘一次；写失败只记日志、邮件仍放行。繁忙 MX 上不再每次命中都重写约 1 MB 全表并持全局锁。

---

## 新提交审查

- `100d999` 端口预检（`test_greylist.py:27-38`）：连接 `127.0.0.1:1465` 成功即 `sys.exit(2)`，防止误连 stray daemon；`run_gl_isolated.sh` 只清理 stray 进程、实例生命周期交还测试脚本自身——设计合理，无注入面。
- `2f0d023` 仅文档，无代码影响。
- `0a21ab7`（备注 1 的修复，三重加固，均核对无误）：
  - `cmaild`（`main.c:173`）与 `cmailweb`（`webapp/main.go:1078`）启动时 `geteuid()==0` 即拒绝退出；`cmailctl` 仅告警（救援场景允许 root）。systemd user service + `scripts/grant_bind.sh` 的 `cap_net_bind_service` 已覆盖特权端口，拒绝 root 无功能损失。这从根上保证套件在 rj103 上以非特权用户运行。
  - `test_greylist.py` 新增 `IS_ROOT` 检测：4c/8b 两处 chmod 类注入在 root 下直接 `SKIP`（而非伪装成通过），非 root 下照常断言。
  - **4c 改用从未见过的元组** `unreadable-probe@fresh.example`：可读表→450（记录新元组）、不可读表→250（fail-open），消除了"已是 whitelist、两种情况都 250"的无信号缺陷。我对此做了 mutation 验证——正确实现 code=250 通过，去掉 fail-open 后 code=450 失败，确认新 4c 能杀死变异体。
- 全局扫描：无遗留调试输出、无 TODO/FIXME；前几轮修复点（`app_tok` 夹紧、`seqset` 夹紧、`MIME_MAX_DEPTH`、`cap_total`、R-1/R-2/R-3 等）抽查存活，无回归。

---

## 备注（非缺陷，无需修改）

- 上轮第二条备注（本地未实测）经确认不成立：实际测试在 **rj103 这台 Linux 机器上真实运行**，非模拟环境。部署环境 `test_greylist.py` 21/21、`test_relay_regress.py` 6/6、`test_dkim_verify.py` 4/4 均为实测结果。本轮审核结论为静态审读 + mutation 逻辑验证，与 rj103 实测互为印证。

---

## 补充实证（2026-12-04）

**root 拒绝的动态验证完成**：在 rj103 上以 `sudo ./cmaild` 与 `sudo ./cmailweb` 实际运行，两个二进制均立即退出并打印预期拒绝信息（"refusing to run as root …" / "refusing to run as root — use the systemd user service"）——静态核对的 root 拒绝行为得到运行时实证，上一轮"唯一未做动态验证"事项闭环。
