# cmail — 纯 C 实现的 Linux 电子邮件服务器

`cmail` 是一个用纯 C 语言(C99)从零实现的邮件服务器,支持
**SMTP**、**POP3**、**IMAP4rev1** 三种协议,以 **systemd user 服务** 方式管理,
并附带一个 **Go 编写的 Web 管理台**(参数修改、用户管理、服务控制、诊断),
可在普通用户权限下运行,已部署并测试于 `rj103` 服务器。

```
客户端 A ──SMTP──▶ ┌───────────────────────────────┐
                   │   cmaild (systemd user 服务)  │
客户端 B ◀─POP3──  │  fork-per-connection          │──▶ Maildir 存储
                   │  SMTP 2525 / POP3 1110        │    data/users/<user>/
客户端 C ◀─IMAP──  │  IMAP 1143                    │      new/ cur/ tmp/
                   └───────────────────────────────┘      cmail-uidlist
```

## 功能总览

| 协议 | 实现内容 |
|------|----------|
| SMTP (RFC 5321 简化) | HELO/EHLO、MAIL、RCPT、DATA(含点填充/去填充)、RSET、NOOP、VRFY、HELP、QUIT;PIPELINING、SIZE、8BITMIME;多收件人;本地投递到 Maildir,自动添加 `Received`/`Return-Path`/`Delivered-To` 头;未知用户返回 550;不支持中继(仅本域投递) |
| POP3 (RFC 1939) | USER/PASS、STAT、LIST、UIDL、RETR、TOP、DELE、RSET、NOOP、CAPA、QUIT;RETR 自动标记已读;DELE 在 QUIT 时生效;字节填充(输出端)保证与 SMTP 去填充可逆 |
| IMAP4rev1 (RFC 3501 子集) | LOGIN、AUTHENTICATE PLAIN、CAPABILITY、NOOP、SELECT/EXAMINE、FETCH(FLAGS、UID、RFC822.SIZE、INTERNALDATE、ENVELOPE、BODY、BODYSTRUCTURE、BODY[part]、BODY[HEADER.FIELDS]、BODY[TEXT]、`<partial>` 局部抓取)、STORE(+/-FLAGS、.SILENT、系统标志+自定义关键字)、SEARCH(标志/头字段/正文/日期/大小/UID/序号集/NOT/OR/组合)、COPY、MOVE、EXPUNGE、CLOSE、UNSELECT、LIST/LSUB(通配符 `*` `%`)、STATUS、CREATE/DELETE/RENAME、APPEND(带标志与内部日期)、UID FETCH/STORE/SEARCH/COPY/MOVE、UIDPLUS(`APPENDUID`/`COPYUID`)、ID、NAMESPACE |
| TLS (OpenSSL 3) | **STARTTLS**(SMTP, RFC 3207)、**STLS**(POP3, RFC 2595)、**STARTTLS**(IMAP, RFC 3501)明文升级;**隐式 TLS 端口** SMTPS/POP3S/IMAPS(连接即握手);握手前丢弃管道中的明文数据、重置会话状态(RFC 3207);仅协商 TLSv1.2/1.3;I/O 层经 OpenSSL 透明加解密;证书缺失时优雅降级为纯明文 |
| SMTP AUTH (LOGIN/PLAIN) | 客户端提交认证(仅 TLS 连接上提供);与 IMAP/POP3 共用 `auth_check` 与认证失败限速;登录名兼容 `user@本域` 形式(自动剥离本域后缀) |
| 出站直投 (relay) | 认证会话可向非本域地址发信:收件域 MX 解析(自实现 UDP DNS,RFC 5321 隐式 MX 回退)→ 25 端口投递 → 机会式 STARTTLS;文件队列(`data_dir/outqueue/`)+ 指数退避重试(5 分钟起步,48 小时放弃)→ 永久失败自动生成退信(Mailer-Daemon);**未认证会话一律拒绝外域**(永不开放中继);出站邮件 DKIM 签名(rsa-sha256, relaxed/relaxed;密钥缺失时自动跳过) |
| 灰名单 (greylisting) | 入站 MX 邮件的严格三元组灰名单（来源 IP /24 + 信封发件人 + 收件人）：未知三元组临时 450,正常 MTA 重试后自动转正白名单（IP 按 /24 匹配、重试最小间隔 5 分钟、白名单 60 天/未重试 7 天自动过期、过期条目随查询清理）；**认证会话与出站投递不受影响**;`cmailctl greylist [list\|clear\|allow <ip> <sender> <rcpt>]` 管理,config `greylist: 0` 可整体关闭 |
| 垃圾分类外挂 (决策模型) | DATA 接收后调用外部决策模型 API（如 Laya）做内容级分类：**仅支持 OpenAI 兼容接口**（/v1/chat/completions 风格；响应需携带 `{"decision": "clean\|junk\|spam", "score": 0-1}` 决策 JSON,位于 choices[0].message.content 或响应体顶层）；判定 junk/spam → 投递到垃圾邮件文件夹 + X-Spam-Flag 头（**永不拒收**）,任何失败/超时 → 投递收件箱（fail-open）；仅 MX 入站信调用,config `spam_filter: 0` 可整体关闭 |
| 特殊文件夹 + 中文文件夹 | 每次登录自动预建 RFC 6154 特殊文件夹 `Sent/Drafts/Junk/Trash`,LIST 带 `\Sent \Drafts \Junk \Trash` 属性(现代客户端自动绑定到"已发送邮件/草稿"等);**IMAP modified UTF-7(RFC 3501 §5.1.3)完整实现**——中文等非 ASCII 文件夹名(CREATE/SELECT/APPEND/DELETE/RENAME/STATUS/LIST 通配)全链路支持,磁盘目录存 UTF-8 原名 |

端口一览(**客户端端口仅 TLS;smtp 25 仅为 MX 收信开放**):

| 协议 | 明文 | 隐式 TLS(标准端口) |
|------|------|----------|
| SMTP | 25(仅 MX 收信,机会式 STARTTLS;0=关闭) | 465 (SMTPS) |
| POP3 | **禁止** | 995 (POP3S) |
| IMAP | **禁止** | 993 (IMAPS) |

互联网上其他邮件服务器经 MX 投递只走 25 端口(RFC 5321,明文 + 机会式
STARTTLS),因此 `smtp_port=25` 是唯一的明文例外——它是"接收外部来信"的
开关;客户端协议(POP3/IMAP)没有这个需求,保持 TLS-only。

明文端口的三重防线(客户端端口):

1. **管理台不提供**:Web UI 配置页没有 pop3/imap 明文端口的任何输入项,端口指示灯只显示 TLS 端口(smtp_port 作为 MX 收信端口提供输入项);
2. **保存强制置 0**:即使向保存接口提交伪造的 `pop3_port=110`,后端也会忽略并强制写 0(有防篡改测试覆盖);`smtp_port` 表单可写,但经范围/冲突校验;
3. **守护进程拒绝启动**:`cmaild` 检测到 `pop3_port/imap_port` 任一非 0 时直接退出并给出明确报错——手工改配置也无法以明文客户端端口运行。

**特权端口说明**:465/995/993 小于 1024,非 root 绑定依赖 cmaild 二进制上的
文件能力 `cap_net_bind_service=ep`(部署脚本通过 `scripts/grant_bind.sh`
自动授予:有 docker 时用容器运行宿主 setcap,否则给出 sudo 命令)。
**每次 `make` 重新编译后需重跑一次 `grant_bind.sh`**,文件能力不随重编译保留。

存储层:

- **Maildir 格式**(每用户 `new/ cur/ tmp/`),投递与投取天然免锁
- **Maildir++ 文件夹**(`.Folder` 目录,层级分隔符 `.`),IMAP 可建多层文件夹
- **UID 管理**:`cmail-uidlist` 文件 + fcntl 文件锁,UID 持久、递增、不复用
- **标志**:`:2,DFRST` 系统标志 + `cmail-keywords` 自定义关键字
- **认证**:`users.txt`(`user:salt:sha256(salt+password)`),自实现 SHA-256(FIPS 180-4,含自检向量),盐来自 `/dev/urandom`

配置:`config.json`,使用第三方库 [cJSON](https://github.com/DaveGamble/cJSON)
(MIT 许可,源码随仓库置于 `third_party/cjson/`)解析与生成。

工程结构:

```
src/
  common.h   全部共享声明          smtp.c    SMTP 服务器
  log.c      带时间戳日志          pop3.c    POP3 服务器
  config.c   cJSON 读写 JSON 配置  imap.c    IMAP 服务器(最大模块)
  util.c     套接字/缓冲/编码/日期  mime.c    MIME 树解析(BODYSTRUCTURE 基础)
  sha256.c   SHA-256 纯 C 实现     main.c    cmaild:poll 多监听 + fork 并发
  auth.c     用户库                cmailctl.c 用户管理工具
webapp/
  main.go    Web 管理台(纯标准库:net/http + html/template + embed)
  templates/ 管理台页面(配置/用户/诊断)
systemd/            cmail.service 与 cmail-web.service(systemd user 单元)
third_party/cjson/  cJSON v1.7.19 官方源码(第三方,MIT)
config.json            配置文件(端口等守护进程参数)
tests/
  test_suite.py       端到端协议测试(121 项;`tls` 参数下全套运行于加密端口)
  stdlib_clients.py   用 Python 标准库 smtplib/poplib/imaplib 做独立交叉验证
  test_webui.py       Web 管理台功能测试(37 项,含登录流程与 CSRF)
  test_tls.py         TLS 专项(隐式端口/STARTTLS/协商版本/明文拒绝)
  test_hardening.py   加固回归(84 项:认证失败限速/UID 高水位/UIDPLUS/会话过期/并发保存;自起独立实例)
  abuse.py            异常流量与畸形输入压力测试(截断/超长/恶意字面量/中途断开)
  asan_run.sh         在临时目录以 ASan/LSan 构建跑全部套件(fork 模式逐连接泄漏检查)

  maild_diag.sh / maildhard_diag.sh / o2b_run.sh / o2_repro3.sh /
  trace_vanish.py / bisect_vanish.py / repro_fetch_crash.py /
  maildlife_repro.py
                      调试辅助(单实例生命周期/限速逐段追踪/崩溃复现)
Makefile              `make` 构建 cmaild + cmailctl
scripts/deploy.sh     一键部署脚本(上传/编译/装服务/启停/测试)
```

## 在 rj103 上部署

rj103 免密 SSH 可达。**推荐方式**:`scripts/deploy.sh` 一键完成(上传 → 编译 →
安装 systemd user 单元 → 启动 → 测试):

```bash
bash scripts/deploy.sh rj103 cmail
```

手动分步等价于:

```bash
# 1. 上传并编译
tar czf - src Makefile config.json tests systemd third_party | ssh rj103 'mkdir -p ~/cmail && tar xzf - -C ~/cmail'
ssh rj103 'cd ~/cmail && make'

# 2. 自检(SHA-256/通配符/用户名校验)与建用户
ssh rj103 'cd ~/cmail && ./cmailctl selftest
           ./cmailctl -c config.json adduser alice secret1
           ./cmailctl -c config.json adduser bob secret2'

# 3. 安装 systemd user 服务并启动
ssh rj103 'mkdir -p ~/.config/systemd/user
           cp ~/cmail/systemd/cmail.service ~/.config/systemd/user/
           systemctl --user daemon-reload
           systemctl --user enable --now cmail.service'

# 4. 验证监听
ssh rj103 'ss -tln | grep -E "2525|1110|1143"'

# 5. 运行测试(服务器本地)
ssh rj103 'cd ~/cmail && python3 tests/test_suite.py 127.0.0.1 2525 1110 1143'
# 也可从任何机器跨网络运行(防火墙放行时):
#   python3 tests/test_suite.py 192.168.0.103 2525 1110 1143
```

### 服务管理(systemd user 模式)

`cmaild` 前台运行,由 systemd 负责后台化与进程生命周期(`Type=simple`),
**因此没有 `-d` 参数**:

```bash
systemctl --user start cmail      # 启动
systemctl --user stop cmail       # 停止
systemctl --user restart cmail    # 重启(改完 config.json 后)
systemctl --user status cmail     # 状态
systemctl --user disable cmail    # 取消开机自启
journalctl --user -u cmail -f     # 跟踪日志(stderr 直通 journal)
loginctl enable-linger            # 注销后服务仍存活(需 sudo/polkit,一次性)
```

## Web 管理台(Go)

`webapp/` 是一个纯 Go 标准库(无第三方依赖)的 Web 应用,以
`cmail-web.service`(systemd user)运行在 `:8090`,提供:

| 页面 | 功能 |
|------|------|
| 配置参数 `/config` | 读写 `config.json` 守护进程参数(主机名、域、监听地址、MX 收信端口、TLS 三端口、单封邮件上限、日志级别、存储路径、证书路径);服务启动/停止/重启;TLS 端口连通性指示灯。保存时有服务端校验(端口范围/互异/IP 合法性/证书必填),并提示重启生效。**pop3/imap 明文端口不提供且一律强制置 0;smtp_port 作为 MX 收信端口(25)提供并可编辑** |
| 用户管理 `/users` | 用户列表(含邮箱目录状态)、添加用户、删除用户、修改密码。**用户操作复用 `cmailctl`**(子进程调用,无 shell),保证与 C 版哈希格式/校验规则完全一致;添加时自动转为小写与登录行为对齐 |
| 诊断 `/diag` | `cmailctl selftest` 输出、`journalctl --user -u cmail` 最近 60 行日志 |

安全设计:**HTTPS**(复用邮件服务器证书,未配置证书时回落 HTTP 并告警)、
**用户名密码登录**(凭据由 `cmailctl webadmin` 生成,见下)、
CSRF token(cookie + 表单隐藏字段,哈希比对)、参数经 `exec` 参数数组传递
(无 shell 注入面)、`html/template` 自动转义。

启动参数:

```
cmailweb [-root $HOME/cmail] [-addr 0.0.0.0:8090] [-unit cmail]
```

### 管理台登录凭据

```bash
ssh rj103 'cd ~/cmail && ./cmailctl -c config.json webadmin'
# username: web3f9a2b1c
# password: kX7_mQz2vBn8pLw4RtY6
# (stored as sha256(salt+password) in config.json; shown once)
```

- 可带参数指定用户名:`./cmailctl webadmin myadmin`(密码始终随机生成)
- 密码 20 位随机字符,**仅显示一次**;config.json 只保存
  `sha256(salt + password)`(随机盐),明文永不落盘
- 重新执行 `webadmin` 即换密码,**所有已登录会话立即失效**
  (会话 token 以密码哈希作为签名密钥)
- 未生成凭据时登录页会提示先执行上述命令

构建(在 rj103 上,工具链免 root 安装在 `~/toolchain/go1.22.5`;部署脚本会
自动执行,手动安装工具链的方式如下):

```bash
curl -L -o go.tgz https://mirrors.aliyun.com/golang/go1.22.5.linux-amd64.tar.gz
ssh rj103 'mkdir -p ~/toolchain && tar xzf go.tgz -C ~/toolchain && mv ~/toolchain/go ~/toolchain/go1.22.5'
export PATH=$HOME/toolchain/go1.22.5/bin:$PATH
cd ~/cmail/webapp && go build -o ../cmailweb .
```

部署脚本会自动完成构建与服务安装;浏览器访问 `http://rj103:8090/`。

## 启动参数

```
cmaild [-c config.json] [--service smtp|pop3|imap]
  -c <file>    配置文件(默认 config.json;缺失时自动生成默认配置)
  --service X  只启动一个服务(smtp、pop3 或 imap)
  -h, --help   帮助
```

## 配置(`config.json`)

所有键可省略,缺省使用内置默认值;`config.json` 缺失时守护进程会自动生成
一份默认配置再启动(显式 `-c` 指定的文件缺失则报错退出):

```json
{
    "hostname":      "rj103",
    "domain":        "cmail.local",
    "data_dir":      "./data",
    "users_file":    "./data/users.txt",
    "listen_addr":   "0.0.0.0",
    "smtp_port":     0,
    "pop3_port":     0,
    "imap_port":     0,
    "max_mail_size": 10485760,
    "verbose":       1,
    "tls_cert":      "./certs/server.crt",
    "tls_key":       "./certs/server.key",
    "smtps_port":    465,
    "pop3s_port":    995,
    "imaps_port":    993,
    "auth_fail_max": 10,
    "auth_fail_window": 600,
    "web_session_ttl": 28800
}
```

改完配置 `systemctl --user restart cmail` 生效。以 root 运行时可将端口改回
25/110/143。

**认证失败限速**(`auth_fail_max` / `auth_fail_window`,默认 10 次 / 600 秒,
`auth_fail_max` 设 0 关闭):同一来源地址在窗口内认证失败——POP3、IMAP 与
管理台登录共用同一计数——达到上限后,该地址的登录在窗口结束前一律拒绝
(拒绝发生在校验密码之前且不计入次数;成功登录不清零计数,防止"夹带重置"
式爆破),窗口到点自动解封。`web_session_ttl` 是管理台登录的服务端强制有效期。

## 手工体验

```bash
# 用任意邮件客户端(如 Thunderbird)指向 rj103:
#   SMTP: 192.168.0.103:2525(无加密/无认证,任意发件地址)
#   POP3: 192.168.0.103:1110(alice / secret1)
#   IMAP: 192.168.0.103:1143(alice / secret1)

# 命令行体验:
ssh rj103
printf 'USER alice\r\nPASS secret1\r\nSTAT\r\nQUIT\r\n' | nc 127.0.0.1 1110
printf 'a1 LOGIN alice secret1\r\na2 SELECT INBOX\r\na3 LOGOUT\r\n' | nc 127.0.0.1 1143
```

## 测试结果(rj103 实测)

| 套件 | 覆盖 | 结果 |
|------|------|------|
| `tests/test_suite.py` | 105 项:SMTP 错误路径(550/503)、点填充往返、POP3 全命令与真删除、IMAP 信封/结构化抓取/部分抓取/标志/搜索/复制/移动/清理/APPEND 字面量/AUTHENTICATE PLAIN、跨协议闭环;`tls` 参数下全套断言运行于隐式 TLS | **105/105**(TLS 465/995/993 模式实测) |
| `tests/stdlib_clients.py` | 用 smtplib/poplib/imaplib(真实软件同款解析器)交叉验证 | **21/21** |
| `tests/test_webui.py` | Web 管理台:登录页(错误凭据拒绝/登出/重新登录)、CSRF 强制、配置保存回读与防篡改(明文端口注入被剥离)、UI 重启服务、用户增删改密(**web 创建的用户实测可登录 C 守护进程**) | **33/33** |
| `tests/test_tls.py` | TLS:隐式 SMTPS/POP3S/IMAPS 连接与登录、STARTTLS/STLS 升级(明文端口关闭时自动跳过并验证拒绝连接)、协商 TLSv1.2+、加密邮件跨协议可见、TLS 内不再通告升级命令 | **17/17**(纯 TLS 模式)/ **24/24**(混合模式) |
| `cmailctl selftest` | SHA-256 FIPS 向量、通配符、用户名校验 | 全部通过 |
| ASan/LSan 全流量复检 | 含 TLS 路径的全部测试流量,插桩守护进程退出报告 | **0 泄漏,0 内存错误** |
| systemd user 服务 | `systemctl --user start/stop/restart/status`、崩溃自动拉起(`Restart=on-failure`) | 全部验证 |

调试过程中定位并修复的典型问题:`sizeof` 类型名缺括号、`snprintf` 截断
SHA-256 hex(认证永远失败)、INBOX 路径校验顺序错误(投递 451)、
`uidlist` 解析笔误(UID 永久失效)、`SEARCH` 内容缓存跨消息泄漏、
Maildir 唯一名未按规范将微秒零填充 6 位导致 UID 顺序偶发颠倒(测试套件
三轮以内复现并回归)。

## 已知限制(按实验场景取舍)

- 出站直投的送达率取决于 SPF/PTR/DKIM 三件套:SPF 在域名面板添加;PTR 向运营商申请(企业宽带可办);DKIM 密钥用 `cmailctl dkim` 生成并发布 TXT 记录。三者未配齐时,Gmail/Outlook.com 可能拒收或进垃圾箱
- TLS 使用自签名证书(实验可信,生产应换 CA 签发证书)
- 不做外域中继;RCPT 只接受本机存在的用户
- IMAP 会话内不推送新邮件到达通知,重新 SELECT 后可见;不支持 CONDSTORE/QRESYNC/IDLE
- `BODY[part]` 支持 multipart 顶层与 message/rfc822 嵌套一层;深层嵌套 MIME 有限
- 用户名限 `[a-z0-9._-]`(首字符字母数字);文件夹名限字母数字、`.` `-` `_` 空格
- 密码哈希为单轮 SHA-256(盐),实验用途足够;生产场景应换 bcrypt/argon2
- 脚本场景建议用 stdin 传密码,避免明文进 argv(`ps`/`/proc/<pid>/cmdline` 可见):
  `./cmailctl -c config.json adduser alice -` < 回车后输入密码,或 `echo -n "$PASS" | ./cmailctl -c config.json passwd bob -`
- IMAP 无 IDLE/通知类扩展;并发安全以文件锁 + UID 高水位保证,不支持
  多实例分布式部署

## 第三方组件

- [cJSON](https://github.com/DaveGamble/cJSON) v1.7.19(MIT License),
  源码随仓库保存在 `third_party/cjson/`,用于 `config.json` 的读写。
