# Grabby — 抓包小助手

> 本工具仅供学习使用，请勿用于非法用途，仅限提取本人帐号相关信息。提取后的信息请妥善使用，切勿泄露给第三方或陌生人。因您本人泄露原因导致的损失，由您本人承担，本工具概不负责。

## 为什么需要 Grabby？

市面上很多抓包工具（Charles、Fiddler、Reqable 等）面向技术人员设计，非技术用户上手成本高。

随着 AI 技术普及、编程门槛降低，个人使用的小工具越来越多。这些小工具往往需要用户提取自己的登录信息（如 Token、Cookie 等）才能正常使用。

**Grabby 因此诞生** —— 一款轻量、易用的本地 HTTPS 抓包助手，帮助普通用户安全地提取自己账号的认证信息。

## 工作原理

Grabby 采用 **本地 HTTPS MITM（中间人）代理** 方案，核心流程如下：

```
客户端 App  ──►  系统代理(127.0.0.1:8888)  ──►  Grabby MITM 代理
                                                    │
                                          ┌─────────┴─────────┐
                                          │  解密 HTTPS 流量   │
                                          │  解析 HTTP 报文    │
                                          │  提取 Token/Cookie │
                                          └─────────┬─────────┘
                                                    │
                                          真实服务器 ◄┘
```

### 核心模块

| 模块 | 说明 |
|------|------|
| **MITM 代理** | 监听本地端口，处理 `CONNECT` 隧道，对目标域名进行 TLS 解密 |
| **证书颁发机构** | 自动生成 CA 根证书，并按域名动态签发服务器证书 |
| **CA 安装器** | Windows 下通过 `certutil` 将 CA 安装到用户受信任根证书 |
| **系统代理** | Windows 下自动设置/恢复 WinINet 系统代理 |
| **HTTP 解析** | 支持 Content-Length、chunked、gzip/deflate 解压 |
| **HTTP/2** | 对 h2 连接透明转发（二进制流） |

## 快速开始

### 环境要求

- Go 1.22+
- Windows 10/11（系统代理与 CA 安装功能；代理核心跨平台可用）

### 编译

```bash
git clone <repo-url>
cd Grabby
go build -o grabby.exe .
```

### 使用步骤（图形界面 · 推荐）

**双击运行 `grabby.exe`**，会自动打开浏览器控制台（`http://127.0.0.1:19527`）：

1. 点击 **「安装证书」** — 首次使用必须，安装 CA 到受信任根证书
2. 点击 **「开始抓包」** — 启动代理并自动设置系统代理
3. 打开目标 App，正常登录
4. 在页面下方 **抓包日志** 中查看 Token、Cookie 等
5. 点击 **「停止抓包」** 或关闭程序窗口（Ctrl+C），系统代理自动恢复

### 使用步骤（命令行）

**1. 安装 CA 根证书（首次使用必须）**

```bash
# 静默安装到用户受信任根证书
grabby.exe -install-ca

# 或打开图形化安装向导
grabby.exe -open-ca
```

**2. 启动抓包（CLI 模式）**

```bash
grabby.exe -cli -set-proxy
```

**3. 打开目标 App，正常使用登录功能**

Grabby 会在控制台输出抓到的请求，并自动提取 `Authorization`、`Cookie`、`Token` 等字段。

**4. 按 `Ctrl+C` 停止**，系统代理会自动恢复。

### 命令行参数

| 参数 | 默认值 | 说明 |
|------|--------|------|
| *(无参数)* | — | **默认启动图形控制台**（浏览器打开） |
| `-cli` | `false` | 使用命令行模式 |
| `-port` | `8888` | 本地代理监听端口 |
| `-cert-dir` | `%AppData%/Grabby/certs` | 证书存储目录 |
| `-host` | | 仅抓包匹配的域名（子串过滤） |
| `-mitm-host` | | 仅对指定域名做 TLS 解密，其余直连 |
| `-path` | | 仅抓包匹配的路径（子串过滤） |
| `-all` | `true` | 解密全部 HTTPS 并抓包 |
| `-set-proxy` | `false` | 自动设置 Windows 系统代理 |
| `-install-ca` | `false` | 安装 CA 到用户受信任根证书 |
| `-open-ca` | `false` | 打开 CA 证书安装向导 |

### 示例：只抓特定域名

```bash
grabby.exe -set-proxy -all=false -mitm-host=api.example.com -host=api.example.com -path=/login
```

## 目录结构

```
Grabby/
├── main.go                      # 程序入口（默认 GUI，-cli 命令行）
├── internal/
│   ├── app/
│   │   └── service.go           # 业务逻辑（证书/抓包/代理）
│   ├── ui/
│   │   ├── web.go               # Web 控制台 API
│   │   └── static/index.html    # 图形界面页面
│   ├── capture/
│   │   ├── proxy.go             # HTTPS MITM 代理核心
│   │   ├── httpmsg.go           # HTTP 报文解析/构建
│   │   ├── event.go             # 抓包事件与回调
│   │   └── console.go           # 控制台日志
│   ├── cert/
│   │   ├── authority.go         # CA 与域名证书管理
│   │   └── installer_*.go       # CA 安装（Windows/其他）
│   └── sysproxy/
│       └── windows.go           # Windows 系统代理设置
└── README.md
```

## 常见问题

**Q: HTTPS 抓不到内容？**

请确认：
1. 已安装 CA 根证书（`-install-ca`）
2. 安装 CA 后需**重启目标 App**
3. 目标 App 是否使用了证书锁定（Certificate Pinning），此类 App 无法 MITM

**Q: 微信/部分 App 抓不到？**

部分 App 不走系统代理或使用 QUIC/HTTP3，Grabby 目前仅支持 HTTP/1.1 明文解析和 HTTP/2 透明转发。

**Q: 非 Windows 怎么用？**

手动将系统/浏览器代理设置为 `127.0.0.1:8888`，并手动安装 `ca.crt` 到受信任根证书。

## 免责声明

本工具仅供**学习研究**使用。使用者应遵守相关法律法规，**仅限提取本人电脑及本人账号相关信息**，不得用于窃取他人数据或任何非法用途。因使用者自身行为导致的任何后果，由使用者自行承担。

## License

MIT
