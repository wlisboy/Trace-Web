# Trace-Web
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](#-开源协议-license)
[![Status](https://img.shields.io/badge/status-active-brightgreen.svg)]()
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Android-9cf.svg)]()
[![Language](https://img.shields.io/badge/language-Go-00ADD8.svg)]()

## 💡 项目简介

**一个基于 Go 开发的 Cloudflare IP 线路探测与在线优选工具**

<img src="https://images.580609.ccwu.cc/file/Trace-Web/1797603832118_Pictures_2026-12-18_22-22-31.webp" alt="Pictures_2026-11-28_22-16-24.png" width=100% />

## ✨ 核心特性

- 📊 **数据概览**：累计结果、近 14 日趋势、今日 / 运行中 / 完成率、查看最近任务
- ⚡ **在线优选**：数据筛选 → 下载测速 → 自动排序 → 导出，单次上限 10 万条
- 🔍 **线路探测**：逐跳 ASN / 运营商 / 所属线路 / 归属地 / 末跳延迟，单次上限 300 条
- 🛰️ **域名探测**：本机端口转发 + TLS 握手旁路，观察 SNI / ALPN / 协商套件 / ECH
- 🕸️ **子网精简**：大网段按 256 切组抽代表先探活，避免逐 IP 探测
- 📤 **多端导出**：21 列字段可自定义，CSV / TXT，支持 Gist、GitHub 仓库、EdgeTunnel
- 🌐 **控制台**：SSE 实时进度、IP 库导入、历史记录重跑；默认局域网可访问（令牌保护）

## 📱 Android 客户端

Kotlin / Jetpack Compose + Miuix / Material 3 界面

<img src="https://images.580609.ccwu.cc/file/Trace-Web/1797605297226_Pictures_2026-12-18_22-36-23_spliced.webp" alt="Pictures_2026-12-18_22-36-23_spliced.webp" width=100% />

<img src="https://images.580609.ccwu.cc/file/Trace-Web/1797605299315_Pictures_2026-12-18_22-46-33_spliced.webp" alt="Pictures_2026-12-18_22-46-33_spliced.webp" width=100% />

- **适配**：最低 **Android 8.0**

## 🚀 快速上手

```bash
# 直接双击/运行即启动 Web 控制台（默认 5191 端口，自动打开浏览器）
dist\windows\Trace-Web\trace_web.exe
trace_web.exe --port 8080 --no-browser         # 指定 8080 端口，且不自动打开浏览器
trace_web.exe -h                               # 查看帮助
trace_web.exe -v                               # 查看版本与数据文件日期
```

### 参数说明

| 参数 | 默认值 | 说明 |
| :------ | :------: |:------ |
| （无参数） | — |启动 Web 控制台并自动打开浏览器 |
| `--port` | 5191 |Web 控制台端口（`0` = 随机） |
| `--host` | 0.0.0.0 |监听地址；默认局域网可访问，`127.0.0.1` = 仅本机 |
| `--no-browser` | 关闭 |不自动打开浏览器 |
| `-v` / `--version` | — |打印版本、构建时间与两个数据文件的日期后退出 |
| `-h` / `--help` | — |显示帮助 |

### 局域网访问（手机 / 平板 / 另一台电脑）

<img src="https://images.580609.ccwu.cc/file/Trace-Web/1797603839723_Pictures_2026-12-18_22-22-50.webp" alt="Pictures_2026-12-18_22-22-50.webp" width=100% />

- **只允许本机访问：**加 `--host 127.0.0.1`

- **必须带令牌**：非回环请求一律校验 `?token=` 或 Cookie；本机 `127.0.0.1` 免令牌，令牌每次启动随机生成，重启后请用终端里的新链接

- **是否安全**：持有链接的人可以操作控制台（启动任务、导出、上传），并能读取本机已保存的 GitHub Token / edgetunnel 密码，建议在可信局域网使用，用完关掉控制台

- **地址多少**：只列 IPv4（监听为 `0.0.0.0/tcp4`），`Host` 只接受本机网卡 IP，用 `http://主机名` 访问会被 403 拒绝

### 输入支持

每行一个地址，忽略空行与 `#` 注释，按 host（+端口）自动去重

```bash
1.0.0.1:443              # IPv4
[2606:4700::0]:443       # IPv6
2606:4700::0:443         # 裸 IPv6
example.com:443          # 域名
1.0.0.1/24               # CIDR（仅在线优选）
1.0.0.0-1.0.0.255        # IP 区间（仅在线优选）
```

### Windows: 普通用户模式（ICMP）需放行防火墙

```bash
netsh advfirewall firewall add rule name="All ICMP v4" dir=in action=allow protocol=icmpv4:any,any

netsh advfirewall firewall add rule name="All ICMP v6" dir=in action=allow protocol=icmpv6:any,any

netsh advfirewall firewall add rule name="Trace-Web 5191" dir=in action=allow protocol=TCP localport=5191
```

## 📄 开源协议

详见 [MIT License](LICENSE) 

## 💖 特别鸣谢

- [nxtrace/NTrace-core](https://github.com/nxtrace/NTrace-core) 
- [cmliu/edgetunnel](https://github.com/cmliu/edgetunnel) 
- [PoemMisty/CFData-WEB](https://github.com/PoemMisty/CFData-WEB) 
- [e13815332/ASNIPtest](https://github.com/e13815332/ASNIPtest)
- [Telegram频道/CF_NAT](https://t.me/CF_NAT) 
- [Telegram频道/CMLiussss](https://t.me/CMLiussss)

## ⚠️ 免责声明

1. 本项目（"Trace-Web"）仅供**教育、科学研究及个人安全测试**之目的。
2. 使用者在下载或使用本项目代码时，必须严格遵守所在地区的法律法规。
3. 作者 **wlisboy** 对任何滥用本项目代码导致的行为或后果均不承担任何责任。
4. 本项目不对因使用代码引起的任何直接或间接损害负责。
5. 建议在测试完成后 24 小时内删除本项目相关文件。

------

**如果您觉得项目对您有帮助，请给一个 Star 🌟，这是对我最大的鼓励！**
