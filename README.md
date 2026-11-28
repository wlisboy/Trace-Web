# Trace-Web
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](#-开源协议-license)
[![Status](https://img.shields.io/badge/status-active-brightgreen.svg)]()
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Android-9cf.svg)]()
[![Language](https://img.shields.io/badge/language-Go-00ADD8.svg)]()

## 💡 项目简介

**一个基于 Go 开发的 Cloudflare IP 线路探测与在线优选工具**

<img src="https://images.580609.ccwu.cc/file/1795877456745_Pictures_2026-11-28_22-16-24.webp" alt="Pictures_2026-11-28_22-16-24.png" width=100% />

## ✨ 核心特性

- 📊 **数据概览**：累计结果、近 14 日趋势、今日 / 运行中 / 完成率、查看最近任务
- ⚡ **在线优选**：数据筛选 → 下载测速 → 自动排序 → 导出，单次上限 10 万条
- 🔍 **线路探测**：逐跳 ASN / 运营商 / 所属线路 / 归属地 / 末跳延迟，单次上限 300 条
- 🛰️ **域名探测**：本机端口转发 + TLS 握手旁路，观察 SNI / ALPN / 协商套件 / ECH
- 🕸️ **子网精简**：大网段按 256 切组抽代表先探活，避免逐 IP 探测
- 📤 **多端导出**：21 列字段可自定义，CSV / TXT，支持 Gist、GitHub 仓库、EdgeTunnel
- 🌐 **控制台**：SSE 实时进度、IP 库导入、历史记录重跑；默认只监听本机

## 📱 Android 客户端

Kotlin / Jetpack Compose + Miuix / Material 3 界面

<img src="https://images.580609.ccwu.cc/file/1795877184850_797bf439-7924-4f2a-8505-ef9a65812150.webp" alt="界面" width=100% />



<img src="https://images.580609.ccwu.cc/file/1795877342289_54644151-35eb-4eb5-a568-e84be9804821.webp" alt="界面" width=100% />

- **适配**：最低 **Android 8.0**

## 🚀 快速上手

```bash
# 直接双击/运行即启动 Web 控制台（默认 5191 端口，自动打开浏览器）
dist\windows\Trace-Web\trace_web.exe
trace_web.exe web --port 8080 --no-browser     # 显式启动并指定 8080 端口
trace_web.exe -h                               # 查看帮助
trace_web.exe -v                               # 查看版本与数据文件日期
```

### 启动参数

| 参数 | 默认值 | 说明 |
| :------ | :------: |:------ |
| （无参数） | — |启动 Web 控制台并自动打开浏览器 |
| `web` | — |显式启动 Web 控制台（可省略） |
| `--port` | 5191 |Web 控制台端口（`0` = 随机） |
| `--host` | 0.0.0.0 |监听地址；默认局域网可访问，`127.0.0.1` = 仅本机 |
| `--token` | 随机生成 |局域网访问令牌（仅在 `--host` 非回环时生效，启动时打印） |
| `--no-browser` | 关闭 |不自动打开浏览器 |
| `--data-dir` | 自动定位 |数据目录 |
| `-v` / `--version` | — |打印版本、构建时间与两个数据文件的日期后退出 |

### 局域网访问（手机 / 平板 / 另一台电脑）

默认监听 `0.0.0.0`，启动横幅会同时给出本机地址、局域网链接与二维码

```json
➜ 服务已启动，请访问 http://127.0.0.1:5191
➜ 局域网：复制 http://192.168.1.5:5191/?token=xxxxxxxx 到浏览器打开 → 手机扫码或直接打开
<二维码> → 二维码按该局域网链接生成，位于文字下方，终端需支持 ANSI 颜色
```

- **只允许本机访问：**加 `web --host 127.0.0.1`

- **必须带令牌**：非回环请求一律校验 `?token=` 或 Cookie；本机 `127.0.0.1` 免令牌。令牌可用 `--token` 固定，留空则每次启动随机生成
- **安全**：持有链接的人可以操作控制台（启动任务、导出、上传），并能读取本机已保存的 GitHub Token / edgetunnel 密码。只在可信局域网使用，用完关掉控制台
- **连不上**：Windows 防火墙默认拦截入站，按启动时提示放行端口（管理员）：
  `netsh advfirewall firewall add rule name="Trace-Web 5191" dir=in action=allow protocol=TCP localport=5191`
- **地址**：只列 IPv4（监听为 `0.0.0.0/tcp4`），`Host` 只接受本机网卡 IP，用 `http://主机名` 访问会被 403 拒绝

### 目标输入格式

每行一个目标，忽略空行与 `#` 注释，按 host（+端口）自动去重：

```text
1.0.0.1:443              # IPv4（端口可选）
[2606:4700::0]:443       # IPv6
2606:4700::0:443         # 裸 IPv6
example.com:443          # 域名
1.0.0.1/24               # CIDR（仅在线优选）
1.0.0.0-1.0.0.255        # IP 区间（仅在线优选）
```

### Windows: 普通用户模式（ICMP）需放行防火墙：

```bat
netsh advfirewall firewall add rule name="All ICMP v4" dir=in action=allow protocol=icmpv4:any,any

netsh advfirewall firewall add rule name="All ICMP v6" dir=in action=allow protocol=icmpv6:any,any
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
