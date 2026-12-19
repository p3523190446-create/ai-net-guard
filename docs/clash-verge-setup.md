# 从 Shadowrocket 迁移到 Clash Verge Rev（2026-11-23）

## 为什么要换

Shadowrocket 的 macOS 网络扩展（`MacPacketTunnel`）长时间跑 AI 流式连接后会"假死"：

- 1082 端口仍在监听，系统代理也指向它；
- 但转发到海外节点的连接只握手不回数据（`CONNECT` 返回 200 后无响应），
  表现为 `ConnectError` / `SSL_ERROR_SYSCALL`；
- 同时把 Fake-IP DNS（198.18.0.2）塞进系统解析器，一旦假死会连带国内站点一起卡住。

Antigravity 编辑器挂掉的直接原因就在这里：它的语言服务器反复请求
`daily-cloudcode-pa.googleapis.com`、`aicode.googleapis.com` 全部失败，
UI 层看起来"又挂了"。

## 现在的结构

| 组件 | 说明 |
| --- | --- |
| 代理内核 | Clash Verge Rev 2.5.10 + verge-mihomo v1.19.33 |
| 订阅 | 同一份机场订阅，UA 适配为 `clash-verge/v2.5.10` 时返回标准 Clash YAML |
| 混合端口 | `127.0.0.1:7897`（系统代理指向这里） |
| 控制端口 | `127.0.0.1:9097`，secret `set-your-secret` |
| 代理模式 | 规则模式，系统代理开启（TUN 未启用，见下） |
| 出站分组 | `🎯 出海总控` → `🤖 AI-稳定池`（IPv6 → AnyTLS → VLESS 自动降级），`天机 TIANJI / 🤖 AI / ✨ Gemini / 🎬 影音` 全部指向 `🎯 出海总控` |

配置文件位置：

```
~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/
├── profiles.yaml            # current 指向远程订阅 profile
├── profiles/<uid>.yaml      # 订阅快照（Verge 每次更新会覆盖）
└── clash-verge.yaml         # 运行时配置（由 profile + Merge 生成）
```

`profiles/Merge.yaml` 里保留了 `profile.store-selected: true`，
所以手动选中的节点在重启后依然生效。

## 为什么还需要 HTTP(S)_PROXY 环境变量

Verge 的"系统代理"只影响遵守 macOS 系统代理的程序（Chromium/浏览器等）。
Antigravity 的语言服务器是个 Go 进程，只认 `HTTP_PROXY` / `HTTPS_PROXY`，
原来能工作是因为 Shadowrocket 用 TUN 做了透明代理。

现在由 LaunchAgent 把代理变量写进 launchd 用户域，Finder/Dock 启动的 App 都能继承：

```
~/Library/LaunchAgents/com.ainetguard.proxyenv.plist
└── ~/.local/bin/set-proxy-env.sh   # launchctl setenv HTTP_PROXY/HTTPS_PROXY/NO_PROXY
```

想彻底摆脱环境变量，可以在 Clash Verge 里打开「虚拟网卡模式」——
需要管理员密码安装 `clash-verge-service`，装好后 TUN 接管全局流量，
不再依赖系统代理和环境变量（本机目前没装服务）。

## AI NetGuard 联动

`~/.config/ai-net-guard/config.json` 已经指向 Clash：

```json
{
  "proxy_url": "auto",
  "mihomo_api": "http://127.0.0.1:9097",
  "mihomo_secret": "set-your-secret",
  "mihomo_group": "🎯 出海总控",
  "auto_heal": true
}
```

于是仪表盘的「一键切换最优节点」和自动自愈可以真正调用 mihomo API 切节点，
不再像用小火箭时那样只能提示"检测不到控制端口"。

## 日常维护

刷新订阅（等价于 Verge 界面里的「更新」）：

```bash
UID=$(grep '^current:' ~/Library/Application\ Support/io.github.clash-verge-rev.clash-verge-rev/profiles.yaml | awk '{print $2}')
curl -sS -A "clash-verge/v2.5.10" \
  -o ~/Library/Application\ Support/io.github.clash-verge-rev.clash-verge-rev/profiles/$UID.yaml \
  "<YOUR_SUBSCRIPTION_URL>"
```

排查顺序：

1. `curl -x http://127.0.0.1:7897 https://antigravity.google -o /dev/null -w '%{http_code}'`
   —— 200 说明链路通。
2. 不通就先看 `🤖 AI` 分组选的节点是不是挂了，换一个（或改选 `AI 自动`）。
3. 还不行就更新订阅，机场节点会轮换。
4. `curl -s http://127.0.0.1:18888/api/status | jq .report.overall_status` 看 NetGuard 的判断。

## 注意

- 不要再同时启动 Shadowrocket：它会抢走系统代理（1082）并把 DNS 换回 Fake-IP。
- 开机自启：`com.ainetguard.clash-verge`（Clash Verge）与 `com.ainetguard.proxyenv`（代理变量）两个 LaunchAgent。
- AI NetGuard 自身由 `com.panyuanhao.ai-net-guard` 这个 LaunchAgent 托管（KeepAlive）。

## 统一守护与自愈（AI NetGuard 单守护架构）

为避免多套脚本互相抢改节点导致“一会儿 HK 一会儿超时”，本地已移除独立 cron 看门狗，统一由 **AI NetGuard（`com.panyuanhao.ai-net-guard`，端口 `18888`）** 搭配 Clash Verge `profiles/Script.js` 处理：

1. `Script.js` 在订阅更新后自动构建热点优先的 `🤖 AI-稳定池（fallback）` 与 `🎯 出海总控`，关闭环形海外 DoH，启用 `keep-alive-idle: 15`；
2. `AI NetGuard` 每 30 秒做多点实测（不看单点测速），并监听 Antigravity 流式 `unexpected EOF`；
3. 发现异常并超过阈值后，排除香港/提示行及当前故障叶子节点，按「非家宽 IPv6 → IPv4 AnyTLS → IPv4 VLESS」测活切换并同步顶层分组。

快捷诊断 / 手动控制：

```bash
proxyctl status   # 查看系统代理、环境变量、链路层级与海外/国内实测
curl -s http://127.0.0.1:18888/api/status | jq .report.overall_status
```

## 2026-12-17 天机续购新套餐

- 订阅链接不变（仍为同一份天机 TIANJI 订阅 URL，复用 Clash Verge 原 profile `AiNeticf4goQnYSr55hIk`），续购后套餐切换为 **500GB**、**2027-01-17 到期**，共 **73 个节点**（VLESS 39 / Hysteria2 21 / AnyTLS 12 / reject 1）。
- 原套餐中的「家宽」节点已在机场侧下线（返回 503），新套餐不再包含家宽节点；其余非家宽节点名称与凭据保持一致，当前出口节点（如 `🇺🇸 圣何塞 · 07 · AnyTLS`）无缝续用。
- 已清理 `Script.js`（及本仓库 `clash-ai-override.js`）中的 `GEMINI_OK` 白名单，移除全部失效家宽节点，保留新套餐内实际存在的非家宽可用节点。

## 2026-12-19 AI NetGuard v3.0 升级与三端规则统一

- **根治 6 小时断连根因**：将 2026-12-17 实测通过的 21 个无家宽、无失效优选节点（10 AnyTLS + 11 VLESS TCP，覆盖 SG/JP/US/DE/TW）统一写入 `audits/2026-12-19-tianji-500g-unified/good_names.json`、`clash-ai-override.js` 与 Clash Verge `profiles/Script.js`；彻底剔除 `⚡ 优选 🇯🇵 · 01..10` 与所有 `备用` 死节点；同时修复 `node_exit_family()` 将 `优选` 编号折合为同一家族，避免在同类死节点间打转耗尽防封控额度。
- **人机共治控制中心（`127.0.0.1:18888`）**：
  - 新增人工接管锁定（`manual_lock`）、一键解锁防封控计数（`POST /api/anti-ban/reset`）、清空隔离/CN缓存（`POST /api/quarantine/clear`）、全量订阅节点应急直切（`POST /api/mihomo/switch-any`）及 `🛟 全量应急（人工直选）` 策略组；
  - 新增订阅 URL/YAML 导入与一键刷新、白名单 JSON/audit/文本导入、自定义直连/代理域名编辑、`Script.js` 在线编辑与自动备份一键回滚、纯 Python `clash-verge.yaml` 编译器与 Mihomo 热重载；
  - 新增三端统一导出（`/api/export/clash-script`、`clash-mi`、`shadowrocket`、`whitelist`），含真实订阅链接的产物仅保存在本机 `~/.local/state/ai-net-guard/exports/`，绝不提交公开仓库。
- **三端统一规则**：Mac、Windows 与 iPhone 统一置顶 `AND,((NETWORK,UDP),(DST-PORT,443)),REJECT`（阻断 QUIC 防 Google/Gemini/YouTube 断流或地区泄露）及全套国内外 AI/开发域名规则。
  - Windows 一键同步：`git pull && powershell -ExecutionPolicy Bypass -File .\scripts\sync-windows.ps1`
  - iPhone 端：`NetGuardMobile` 已对齐统一节点顺位与规则生成器；即用导出文件可直接在 Mac `http://127.0.0.1:18888` 下载。
