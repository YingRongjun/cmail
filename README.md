# cmail — 纯 C 实现的 Linux 电子邮件服务器

`cmail` 是一个用纯 C 语言(C99)从零实现的邮件服务器,支持 **SMTP**、
**POP3**、**IMAP4rev1** 三种协议,以 **systemd user 服务**方式在普通用户
权限下运行,并附带一个 **Go 编写的 Web 管理台**(参数修改、用户管理、
服务控制、诊断)。

安全与身份能力齐全:**TLS 全覆盖**(客户端端口 TLS-only)、**DKIM 签名**、
**出站直投 relay**、**灰名单**、**认证失败限速**、**软删除留痕**,并可通过
决策模型 API(OpenAI 兼容或 Jev 兼容)做内容级垃圾分类。

```
外部 MTA ──SMTP:25──▶ ┌────────────────────────────┐
                       │  cmaild (systemd user 服务) │
客户端 ◀─IMAPS:993──   │  fork-per-connection        │──▶ Maildir++ 存储
客户端 ◀─POP3S:995──   │  灰名单 / 决策模型 / DKIM    │    data/users/<user>/
客户端 ──SMTPS:465──▶  │  TLS(OpenSSL 3)             │      new/ cur/ tmp/
                       └────────────────────────────┘
                              ▲ systemctl --user
                       ┌──────┴───────────────┐
                       │ cmailweb (Go, :8090) │  Web 管理台(HTTPS)
                       └──────────────────────┘
```

## 功能总览

| 协议/模块 | 实现内容 |
|------|----------|
| SMTP (RFC 5321 简化) | HELO/EHLO、MAIL、RCPT、DATA(点填充/去填充)、RSET、NOOP、VRFY、HELP、QUIT;PIPELINING、SIZE、8BITMIME;多收件人;本地投递自动添加 `Received`/`Return-Path`/`Delivered-To` 头;未知用户 550;未认证会话永不开放中继 |
| POP3 (RFC 1939) | USER/PASS、STAT、LIST、UIDL、RETR、TOP、DELE、RSET、NOOP、CAPA、QUIT;字节填充与 SMTP 可逆 |
| IMAP4rev1 (RFC 3501 子集) | LOGIN、AUTHENTICATE PLAIN、SELECT/EXAMINE、FETCH(FLAGS/UID/ENVELOPE/BODY/BODYSTRUCTURE/BODY[part]/HEADER.FIELDS/TEXT/局部抓取)、STORE(+/-FLAGS、.SILENT、系统标志+自定义关键字)、SEARCH(标志/头/正文/日期/大小/UID/NOT/OR)、COPY、MOVE、EXPUNGE、CLOSE、UNSELECT、LIST/LSUB、STATUS、CREATE/DELETE/RENAME、APPEND、UID FETCH/STORE/SEARCH/COPY/MOVE、UIDPLUS、ID、NAMESPACE;**NOOP 携带未打标 EXISTS/RECENT/EXPUNGE**(长会话客户端实时感知增删) |
| TLS (OpenSSL 3) | 客户端端口**隐式 TLS**(465/995/993) + SMTP 25 机会式 STARTTLS;仅协商 TLSv1.2/1.3;握手前丢弃管道明文;证书缺失优雅降级 |
| SMTP AUTH | LOGIN/PLAIN(仅 TLS 连接提供);登录名兼容 `user@本域`(自动剥离本域后缀);与 IMAP/POP3/管理台共用认证失败限速 |
| 出站直投 relay | 认证会话可发外域:MX 解析(自实现 UDP DNS)→ 25 端口投递 → 机会式 STARTTLS;磁盘队列 + 指数退避重试(5 分钟起步,48 小时放弃)→ 永久失败自动退信;出站邮件 **DKIM 签名**(rsa-sha256 relaxed/relaxed) |
| 灰名单 | 入站 MX 邮件严格三元组(来源 /24 + 发件人 + 收件人):未知三元组 450,正规 MTA 重试自动转正白名单;`cmailctl greylist [list\|clear\|allow]` 管理;可整体关闭 |
| 决策模型外挂 | DATA 接收后调用决策模型 API 做内容级分类,协议二选一(`spam_api_protocol`,见[决策模型协议](#决策模型协议)):**OpenAI 兼容**——送给模型的是**解码后的文本**(主题与正文转 UTF-8、HTML 去标签;附件只列出文件名,不送内容;上限 16 KiB),响应需携带 `{"decision":"clean\|junk\|spam","score":0-1}`;**Jev 兼容**(TypeSafe Jev、laya)——邮件按字段组成 state,提示词是内置的两个问题,回答是概率。junk/spam → 垃圾邮件文件夹(POP3 客户端看不到它:可设 `spam_junk_delivery` 留在收件箱)+ `X-Spam-Flag`/`X-Spam-Score` 头(**永不拒收**);任何失败/超时 fail-open 投收件箱;仅 MX 入站信调用 |
| 软删除留痕 | 客户端删除(EXPUNGE/POP3 DELE)**不物理删除**,消息移入 `<用户根>/.retention/<文件夹>/` 保留(带删除时间戳与标志),并写审计日志;服务器自身实现 `UID EXPUNGE`(RFC 4315) |
| TLS 证书自动化 | 管理台修改域名/主机名保存时**自动重签自签名证书**(CN=主机名,SAN 覆盖域名),旧证书保留 `.bak-<时间戳>` 留痕 |
| 邮箱配额 | `mailbox_quota` 支持 `5G`/`512M`/`500K`/字节 等写法(config.json 保留原样,webui 人可读显示):SMTP 投递超配额 → 452 Mailbox full(发件方稍后重试);IMAP APPEND 超配额 → NO Mailbox is full;读取/删除不受影响;RCPT 阶段即拒绝(发件方立刻知道满箱) |
| 单封邮件上限 | `max_mail_size` 同样支持 `10M`/`512K`/字节 等写法(config.json 保留原样,管理台"基本"设置里修改):超限 → 552 拒收,EHLO 的 SIZE 即该值;守护进程把整封邮件缓存在内存,故上限为 1G |
| 特殊文件夹 + 中文文件夹 | RFC 6154 SPECIAL-USE(`\Sent \Drafts \Junk \Trash`)自动预建;**IMAP modified UTF-7 完整实现**,中文文件夹名全链路支持 |

端口一览(**客户端端口 TLS-only;25 仅为 MX 收信开放**):

| 协议 | 明文 | 隐式 TLS |
|------|------|----------|
| SMTP | 25(仅 MX 收信,机会式 STARTTLS;0=关闭即不收外域来信) | 465 (SMTPS) |
| POP3 | **禁止** | 995 (POP3S),0=关闭 |
| IMAP | **禁止** | 993 (IMAPS),0=关闭 |

明文端口三重防线:管理台不提供输入项、保存接口强制置 0(防篡改测试覆盖)、
守护进程检测到非 0 直接拒绝启动。

三个 TLS 端口填 0 即关闭该服务。**POP3 通常可以关掉**:它没有文件夹,进
「垃圾邮件」文件夹的邮件对 POP3 客户端不可见,收信端只会以为没收到;收信端都能
IMAP 时,关掉 995 更干净。确实要留 POP3 用户时,把 `spam_junk_delivery` 设为
`inbox`(管理台“决策模型”页),让邮件连同 `X-Spam` 标记头一起留在收件箱。

**特权端口**:465/995/993 非 root 绑定依赖 cmaild 二进制的文件能力
`cap_net_bind_service=ep`,通过 `scripts/grant_bind.sh` 授予(docker 或
passwordless sudo)。**每次 `make` 后需重跑一次**(文件能力不随重编译保留)。

## 快速开始

依赖:C 编译器(gcc)、OpenSSL 3 开发头文件、Go 1.22+(仅管理台需要)、Python 3(仅测试)。

```bash
# 1. 构建
make                                    # 生成 cmaild + cmailctl
cd webapp && go build -o ../cmailweb .  # 可选:Web 管理台

# 2. 自检与用户
./cmailctl selftest
./cmailctl -c config.json adduser alice secret1

# 3. TLS 证书(自签名;生产建议 CA 签发)
scripts/gen_cert.sh certs mail.example.com

# 4. 特权端口绑定授权(非 root 用户)
scripts/grant_bind.sh

# 5. systemd user 服务(邮件服务器 + Web 管理台,均设为自启动)
mkdir -p ~/.config/systemd/user
cp systemd/cmail.service     ~/.config/systemd/user/
cp systemd/cmail-web.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now cmail cmail-web
loginctl enable-linger               # 开机自启的前提(注销后服务仍存活)

# 6. 验证
ss -tln | grep -E ':(25|465|995|993|8090) '
journalctl --user -u cmail -f
```

公网收发信还需要(DNS 设置指南已内置于管理台「域名解析设置指南」):

1. **MX 记录**指向 `mail.<域名>`,**A 记录**指向服务器公网 IP
2. **SPF / DKIM TXT 记录**(DKIM 密钥:`./cmailctl dkim` 生成)
3. **PTR 反向解析**向运营商申请
4. 域名/主机名在管理台「设置 → 基本」中修改——保存时会询问是否重启,
   并且**自动重签 TLS 证书**、自动维护出站 EHLO 身份

### 服务管理(两个服务都是 systemd user 单元)

```bash
systemctl --user start|stop|restart|status cmail       # 邮件服务器
systemctl --user start|stop|restart|status cmail-web   # Web 管理台
systemctl --user enable cmail cmail-web                # 自启动(default.target)
loginctl enable-linger                                 # 一次性;开机自启的前提
journalctl --user -u cmail -f                          # 邮件服务器日志
journalctl --user -u cmail-web -f                      # 管理台日志
```

两个单元都带 `Restart=on-failure` + `RestartSec=2`:进程崩溃后 2 秒自动
拉起;`enable` + `enable-linger` 之后服务器重启也会自动启动。注意:
`cmaild` 只在启动时读取 `config.json`——改配置后需 `restart`;`cmailweb`
的页面模板经 `//go:embed` 编译进二进制,修改 `webapp/` 后需重新
`go build` 并重启 `cmail-web`。

## Web 管理台(Go)

`webapp/` 是纯 Go 标准库应用(无第三方依赖),`cmail-web.service` 运行在
`:8090`,默认 HTTPS(复用邮件证书,缺失时回落 HTTP 并告警):

| 页面 | 功能 |
|------|------|
| 配置参数 | 四个标签页(基本 / 端口与 TLS / 安全防护 / 决策模型)分表保存;保存时弹出自定义确认框:可选**保存并重启**(立即生效)。修改域名/主机名自动**重签 TLS 证书**;「域名解析设置指南」按当前域名生成 MX/A/SPF/DKIM 记录并支持一键复制 |
| 安全防护 | 灰名单开关(element-ui 风格 switch + 帮助弹窗)、认证失败限速参数、并发上限 |
| 决策模型 | 开关、协议(OpenAI 兼容 / Jev 兼容)、过滤力度(严格 0.3 / 平衡 0.5 / 宽松 0.7)、API 地址/密钥/模型 id/超时;失败 fail-open 说明 |
| 用户管理 | 用户列表、增删、改密(复用 `cmailctl` 子进程,无 shell) |
| 诊断 | `cmailctl selftest`、journal 最近日志、端口连通性指示灯 |

安全设计:HTTPS、用户名密码登录(`cmailctl webadmin` 生成随机凭据,
仅显示一次,重置即吊销全部会话)、CSRF token、参数数组传递(无 shell
注入面)、`html/template` 自动转义。

```bash
cd webapp && go build -o ../cmailweb .
./cmailctl -c config.json webadmin    # 生成管理台登录凭据
# 生产运行走 systemd:systemctl --user enable --now cmail-web
```

启动参数(手动前台调试用):

```
cmailweb [-root $HOME/cmail] [-addr 0.0.0.0:8090] [-unit cmail]
```

**运行方式**:`cmail-web.service`(systemd user 单元,仓库 `systemd/` 目录)
以 `-root <部署目录>` 启动二进制,与 `cmail.service` 一样支持
`Restart=on-failure` 崩溃自愈和 `enable` + linger 开机自启。页面模板经
`//go:embed` 编译进二进制——**修改 `webapp/` 下任何源码或模板后,必须
重新 `go build` 并 `systemctl --user restart cmail-web`** 才会生效:

```bash
cd webapp && go build -o ../cmailweb . && systemctl --user restart cmail-web
```

## 配置(`config.json`)

所有键可省略(内置默认值);`hostname` 留空自动派生为 `mail.<domain>`:

```json
{
    "hostname":        "",                       // 留空 = mail.<domain>
    "domain":          "example.com",
    "server_ip":       "",                       // 公网 IP(域名解析指南预填)
    "data_dir":        "./data",
    "users_file":      "./data/users.txt",
    "listen_addr":     "0.0.0.0",
    "smtp_port":       25,                       // MX 收信;0=关闭外域来信
    "smtps_port":      465,                      // SMTP over TLS;0=关闭该服务
    "pop3s_port":      995,                      // POP3 over TLS;POP3 没有文件夹,都用 IMAP 收信时可关掉
    "imaps_port":      993,                      // IMAP over TLS;0=关闭该服务
    "pop3_port":       0,                        // 明文客户端端口禁止非 0
    "imap_port":       0,
    "max_mail_size":   "10M",                    // 单封邮件上限;支持 K/M/G/T 后缀,最大 1G
    "verbose":         1,
    "tls_cert":        "./certs/server.crt",
    "tls_key":         "./certs/server.key",
    "auth_fail_max":   10,
    "auth_fail_window": 600,
    "max_conn_per_ip": 20,
    "max_conns_total": 128,
    "web_session_ttl": 28800,
    "mailbox_quota":   "5G",                  // 保留原样字符串;解析失败兜底 1GB;0/空 = 不限
    "greylist":        0,
    "spam_filter":     0,
    "spam_api_protocol": "openai",               // openai | jev,见“决策模型协议”
    "spam_filter_level": "balanced",             // strict 0.3 | balanced 0.5 | lenient 0.7(jev 协议的可疑阈值)
    "spam_junk_delivery": "folder",              // folder = 进垃圾邮件文件夹 | inbox = 留在收件箱,只加 X-Spam 头(POP3 用户选它)
    "spam_api_url":    "",                       // OpenAI 兼容端点;jev 为 http://127.0.0.1:8000/v1/systemone
    "spam_api_key":    "",
    "spam_api_model":  "",                       // jev 协议下留空 = 由服务端选择
    "spam_api_timeout": 20,                      // 秒;超时即投收件箱
    "dkim_key":        "./certs/dkim.key"
}
```

改完配置 `systemctl --user restart cmail` 生效(管理台保存时会询问是否
顺带重启)。

### 决策模型协议

`spam_api_protocol` 选择 `cmaild` 调用决策模型的协议,其余 `spam_api_*` 两边通用。

**`openai`**(默认):OpenAI 兼容的 `/v1/chat/completions` 风格端点(云端模型,或本地按同样方式
提供服务的模型)。请求是 system 提示词加邮件文本,响应里的
`{"decision":"clean"|"junk"|"spam","score":0-1}` 就是判定。

**`jev`**:Jev 兼容的 `/v1/systemone` 端点——TypeSafe 的 Jev,或 laya 自带的 Jev 兼容接口
(本地部署时如 `http://127.0.0.1:8000/v1/systemone`;`spam_api_key` 填服务端设置的 API key,
`spam_api_model` 留空则由服务端选择检查点,连 Jev 官方接口时填它要求的模型名)。
`spam_api_key` 可以留空:Jev 协议下留空时 cmail 发送默认密钥 `123456`(`SPAM_JEV_DEFAULT_KEY`),
所以模型服务端要嘛把密钥设成它(laya:<code>LAYA_API_KEY=123456</code>),要嘛不设密钥——laya 的
`LAYA_API_KEY` 不设时不校验,设了就必须一致,否则每封都答 401、邮件原样进收件箱(日志里有
`no API key is set, so the default one was sent`)。OpenAI 协议下留空就是不带 Authorization 头。
默认密钥是公开的:模型服务请只监听 127.0.0.1,不要用默认密钥暴露到公网。
这类模型不生成文字:邮件按字段组成 `state`,任务写成带选项说明的问题,回答是每个问题的概率。
这个协议没有 system 提示词,cmail 内置的提示词是下面两个问题:

```json
{"is_spam": {"type": "noul",
             "instructions": "Is this email unsolicited spam or bulk marketing?"},
 "kind":    {"type": "choice", "instructions": "What kind of email is `body`?",
             "criteria": {"conversation": "people writing to each other",
                          "own_notice": "an automated notice about the recipient's own account, order, bill or booking",
                          "promotion": "an advertisement or newsletter",
                          "fraud": "a scam or phishing"}}}
```

`state` 是 `{"subject": …, "from": …, "body": …, "attachments": …}`:字段内容与 OpenAI 协议
所送的文本相同(解码、转 UTF-8、HTML 去标签、附件只列名字),合计限制在约 900 token——
laya 的上下文是 1024 token,留给邮件的约 965 个。估算取分词器实测值的上界:CJK 字符、数字、换行各 1 个 token,
西文每字节约 0.28 个,地址和链接每个字符约 0.45 个(整体再加 2 个),很短的片段(字母数字组、符号组)至少 1 个。
这套价格是在 148 封真实邮件和样本上逐行对账定下来的:最早的版本把带邮箱地址的行少算了(实际比估算多出三分之一),
真实邮件里约四分之一被低估、近两成被 laya 从尾部截掉一截;现在同一批邮件上,估算都不低于实际计数。估算仍然偏低的邮件,
日志里会有一行 `spam: API cut the state`。判定取
`min(P(is_spam), 1 − P(own_notice))`:≥ 0.90 记为 spam,到了**过滤力度**(`spam_filter_level`)
的阈值记为 junk,否则 clean;junk 和 spam 的去向相同,区别只在 `X-Spam-Flag` 头(YES / NO)。
过滤力度在管理台“决策模型”页选,也可以直接写配置:`strict`(严格,0.3)、`balanced`(平衡,0.5,默认)、
`lenient`(宽松,0.7),其它值按 `balanced` 处理;它只用于 Jev 协议——OpenAI 兼容协议下
clean / junk / spam 是模型回答的,没有阈值。

**垃圾邮件放哪**(`spam_junk_delivery`,两种协议通用):`folder`(默认)——可疑和垃圾邮件进「垃圾邮件」文件夹;
`inbox`——留在收件箱,带上 `X-Spam-Flag` / `X-Spam-Score` 头(只要模型给出了判定就带,正常邮件也带:垃圾邮件 YES,
可疑和正常都是 NO,得分到了过滤力度的阈值即可疑)。**POP3 没有文件夹**:cmail 的 POP3 只收
收件箱里的邮件,用 POP3 收信的客户端看不到「垃圾邮件」文件夹,被判为可疑或垃圾的邮件就像没收到一样(日志里是
`delivered … [junk]`)。这样的部署请设为 `inbox`(管理台“决策模型”页的下拉框),邮件照常收到(日志
`delivered … [junk, kept in INBOX]`);客户端按 `X-Spam-Flag: YES` 过滤能拦下垃圾邮件,要连可疑邮件也分开
只能按得分设规则;其它值、不写这一项,都按 `folder` 处理。
服务端答 429 / 503 / 529 时在 `spam_api_timeout` 内重试;其余状态码、无法使用的应答和超时
一律 fail-open。

⚠️ 准确率提示:上面两个问题的措辞,是在 laya-multilingual 检查点上用 74 封标注邮件比较约
45 种问法后选定的。按 cmail 实际发出的请求复测,三档过滤力度在同一批邮件上的表现:

| 过滤力度 | 垃圾/诈骗 36 封进垃圾箱 | 正常邮件 32 封被误放 | 订阅营销 6 封进垃圾箱 |
|---|---|---|---|
| 严格(0.3) | 36/36 | 11/32 | 4/6 |
| 平衡(0.5,默认) | 36/36 | 6/32 | 4/6 |
| 宽松(0.7) | 33/36 | 5/32 | 4/6 |

严格档在这批邮件上没有多拦住垃圾,却多误放了 5 封正常邮件(工资条、验证码、一封回复、两封报价/发票);
宽松档少误放 1 封(一封求职邮件),代价是漏 3 封(“在吗?”、SEO 推广、钓鱼的登录提醒)。
平衡档误放的 6 封是信用卡账单、火车票、退信、两封订单发货这类收件人自己业务的通知,外加那封求职邮件;
同一批邮件上,大模型是 36/36 和 3/32。laya 的文档也写明它的基础检查点“是一个用来做专门化的快速底座,
不是零样本决策引擎”:要更准,需要用自己标注的邮件做微调。

## 工程结构

```
src/                 C 服务端(cmaild + cmailctl)
  smtp.c pop3.c imap.c  三协议服务器
  outbound.c            出站直投 relay(队列/重试/退信/DKIM)
  greylist.c spam.c     灰名单 / 决策模型客户端
  spamtext.c            送给决策模型的文本:解码头与正文、转 UTF-8、去标签;Jev 协议用的分字段 state
  maildir.c auth.c      Maildir++ 存储 / 用户认证
  config.c util.c log.c sha256.c mime.c tls.c dns.c dkim.c
webapp/              Go 管理台(纯标准库) + templates/
systemd/             systemd user 单元
third_party/cjson/   cJSON v1.7.19(MIT,内置源码)
scripts/             gen_cert.sh / grant_bind.sh / deploy.sh
tests/               端到端协议/安全/回归测试套件(见下)
```

## 测试

`tests/` 内含端到端协议测试(SMTP/POP3/IMAP 全命令与错误路径)、TLS 专项、
Web 管理台功能测试(CSRF/防篡改)、加固回归(限速/UID 高水位/UIDPLUS/
软删除/证书重签)、ASan/LSan 全流量插桩复检(0 泄漏),以及灰名单 23 项、
垃圾分类端到端(OpenAI 兼容与 Jev 兼容两种协议)、分类用文本提取(编码/附件/随机输入的
属性测试,含 Jev 协议的分字段 state 与 token 预算)、配置页渲染断言等专项套件。

垃圾分类套件的 M-1 锚定用例(`spam_api_url` 配满 511 字符、走默认端口;
`tests/test_spam_asan.sh --mutant` 可验证该用例确实能抓到修复前的栈越界)
需要 mock API 监听 80 端口,由 docker 临时容器提供——与 `grant_bind.sh`
同一个 docker 依赖;无 docker 时该用例明确失败,不会静默跳过。

调试过程定位修复的典型问题:`snprintf` 截断 SHA-256 hex(认证永远失败)、
UID 高水位解析笔误(UID 永久失效)、SEARCH 缓存跨消息泄漏、Maildir 唯一名
微秒未零填充导致 UID 顺序颠倒、HTTPS 请求写入明文 TLS 会话(对真实云 API
必现)、chunked 响应未解码、认证失败限速与 UID 重用的竞态等——均有回归覆盖。

## 已知限制

- 自签名证书仅适合实验;生产应使用 CA 签发证书(如 Let's Encrypt)
- 密码哈希为单轮盐化 SHA-256;生产场景建议换 bcrypt/argon2
- 配额按用户全部文件夹的总字节数计算,投递时遍历统计(大邮箱下有少量开销);配额满时 POP3/IMAP 读取与删除不受影响
- 退信投递豁免配额:邮箱满的用户仍能收到自己发信的退信通知
- `max_conns_total` 配置超过 1024 时会触及 systemd `TasksMax=1024` 上限(超出部分的连接被优雅拒绝而非崩溃);需要更高并发时两者需一并调整
- 出站送达率取决于 SPF/PTR/DKIM 三件套配齐
- 不支持 IDLE 推送(NOOP 携带 EXISTS 更新兜底)、CONDSTORE/QRESYNC;
  不支持多实例分布式部署
- 深层嵌套 MIME 解析有限(message/rfc822 一层)
- 决策模型的 Jev 兼容协议在未微调的 laya 检查点上准确率明显低于大模型
  (自己业务的通知容易被误放,见[决策模型协议](#决策模型协议))
- 用户名限 `[a-z0-9._-]`(首字符字母数字)

## 开源协议

本项目以 **MIT License** 发布(见 `LICENSE`)。第三方组件(cJSON、
OpenSSL、Go 标准库)均为宽松许可,声明见 `THIRD-PARTY-NOTICES.md`。
