# OpenClash Rule Library 架构与分流方案

更新时间：2026-11-14（Asia/Shanghai）

## 1. 目标

本项目聚合多个公开规则来源，统一完成下载、解析、规范化、去重、冲突处理、优先级排序和客户端输出，最终生成适用于 OpenClash/Mihomo 的稳定配置。

规则库内部保留来源和细分类；最终 OpenClash 配置只暴露少量容易理解的策略组。

## 2. 最终策略组

### 节点选择

- `♻️ 自动选择`：自动测试五个节点。
- `🚀 手动切换`：手动选择节点。

### Apple

- `🍎 AppleFlow Siri`：AppleFlow Siri 独立控制组，选项只有 `DIRECT` 和 `REJECT`，默认 `DIRECT`。不允许代理选项。
- `🍎 AppleFlow AI`：Apple Intelligence、PCC、相册高质量消除、Siri ChatGPT 和视觉智能，选项为 `♻️ 自动选择`、`🚀 手动切换`，不提供 `DIRECT`。
- `🍎 苹果服务`：普通 Apple、iCloud、App Store 等服务，保留 `DIRECT`、自动和手动代理选项。

### AI、媒体和拦截

- `💬 Ai平台`：现有 `AI` 和 `OpenAi` 合并后的普通 AI 服务，保持当前可选策略。
- `🌍 国外媒体`：合并 Telegram、国外媒体、Netflix、YouTube、Bahamut。
- `🌏 国内媒体`：合并 Bilibili、BilibiliHMT、ChinaMedia、NetEaseMusic。
- `🛑 广告拦截`：AWAvenue 和 EasyList，默认 `REJECT`。
- `🛡️ 隐私保护`：EasyPrivacy，独立于广告拦截，默认 `REJECT`，需要排障时可以切换 `DIRECT`。
- `🎯 全球直连`：国内直连和用户明确的直连规则。
- `🐟 漏网之鱼`：最终兜底。

## 3. 规则来源和输出分类

### AppleFlow

内部来源：

- `Siri-Direct.yaml`
- `Apple-PCC.yaml`
- `Apple-AI-Ext.yaml`

生成输出：

- `AppleFlow-Siri-Direct`：动作目标为 `🍎 AppleFlow Siri`。
- `AppleFlow-AI-Proxy`：合并 PCC 和 AI 扩展中需要代理的规则，动作目标为 `🍎 AppleFlow AI`。

`Apple-AI-All` 不单独加载，避免和 PCC、AI 扩展重复。

AppleFlow 的 `googleapis.com` 和 `gstatic.com` 暂不默认纳入 AppleFlow AI，避免把范围过宽的 Google 基础设施全部送入代理；`lens.google.com` 和 `openai-api.arkoselabs.com` 可以作为精确补充。

### Apple 和普通 AI

- `Apple`：通用 Apple 规则，保留但放在 AppleFlow 精确规则之后。
- `AI` + `OpenAi`：内部规范化、精确去重后生成普通 AI 规则，统一指向 `💬 Ai平台`。

### 广告和隐私

默认广告输出：

- `AWAvenue Ads`
- `EasyList`

生成：

- `Ads-Reject` → `🛑 广告拦截`

隐私输出：

- `EasyPrivacy`

生成：

- `Privacy-Trackers` → `🛡️ 隐私保护`

暂不纳入默认输出：

- `BanAD`
- `BanProgramAD`
- `EasyList China`

它们先保留在来源清单中，经过独有规则和误杀分析后再决定是否重新启用。

AWAvenue 继续作为 OpenClash 大陆绕过例外的来源。EasyList 和 EasyPrivacy 不直接生成大陆绕过例外，避免把大量境外广告和隐私域名强制送入 Mihomo。

### 国内、国外和服务分类

国外媒体输出：

- `Telegram`
- `ProxyMedia`
- `Netflix`
- `YouTube`
- `Bahamut`

统一指向 `🌍 国外媒体`。

国内媒体输出：

- `Bilibili`
- `BilibiliHMT`
- `ChinaMedia`
- `NetEaseMusic`

统一指向 `🌏 国内媒体`。

其他服务暂时保留独立分类，未讨论的 Google、Microsoft 和 GFW 规则保持当前配置原样：

- `GoogleFCM`：保持原策略组和规则内容。
- `GoogleCN`：保持原策略组和规则内容。
- `Bing`：保持原策略组和规则内容。
- `OneDrive`：保持原策略组和规则内容。
- `Microsoft`：保持原策略组和规则内容。
- `ProxyGFWlist`：保持原策略组和规则内容。
- `SteamCN`
- `Epic`
- `Origin`
- `Sony`
- `Steam`
- `Nintendo`
- `ChinaDomain`
- `ChinaCompanyIp`
- `Download`

本次架构整理不合并、不删减、不改变上述 Google、Microsoft 和 GFW 规则。

## 4. 规则优先级

最终规则顺序：

```yaml
# 基础直连
- RULE-SET,LocalAreaNetwork,🎯 全球直连
- RULE-SET,UnBan,🎯 全球直连

# AppleFlow 精确规则
- RULE-SET,AppleFlow-Siri-Direct,🍎 AppleFlow Siri
- RULE-SET,AppleFlow-AI-Proxy,🍎 AppleFlow AI

# 广告和隐私
- RULE-SET,Ads-Reject,🛑 广告拦截
- RULE-SET,Privacy-Trackers,🛡️ 隐私保护

# 国内和国外媒体
- 国内媒体规则 → 🌏 国内媒体
- 国外媒体规则 → 🌍 国外媒体

# 普通 AI
- RULE-SET,AI-All,💬 Ai平台

# 其他专用服务
- GoogleFCM、GoogleCN、SteamCN、Bing、OneDrive、Microsoft、游戏平台等

# 通用 Apple
- RULE-SET,Apple,🍎 苹果服务

# 通用代理与国内兜底
- RULE-SET,ProxyGFWlist,♻️ 自动选择
- RULE-SET,ChinaDomain,🎯 全球直连
- RULE-SET,ChinaCompanyIp,🎯 全球直连
- RULE-SET,Download,🎯 全球直连
- GEOIP,cn,🎯 全球直连,no-resolve
- MATCH,🐟 漏网之鱼
```

AppleFlow 规则必须位于通用 Apple、国内域名和 GEOIP 规则之前。

## 5. DNS 与 Fake-IP

继续使用 Fake-IP。除现有局域网域名外，加入 AppleFlow 核心域名排除项：

```yaml
- guzzoni.apple.com
- +.guzzoni.apple.com
- +.siri.apple.com
- dejavu.apple.com
- sequoia.apple.com
- +.smoot.apple.com
- +.push.apple.com
- gspe1-ssl.ls.apple.com
- +.issuer.apple.com
- +.ropes.apple.com
- mask-api.icloud.com
- mask.icloud.com
- mask-h2.icloud.com
- +.app.apple.com
- +.apple-relay.apple.com
- +.apple-relay.cloudflare.com
- +.apple-relay.fastly-edge.com
- +.apple-relay.akamaized.net
```

不要在 DNS 配置中使用 `system`，继续使用明确的 DNS 地址，避免回环。

## 6. 规则库构建原则

1. 所有来源先转换为统一内部格式。
2. 精确重复规则只保留一份，并记录全部来源。
3. 不把 `DOMAIN-KEYWORD` 自动转换成 `DOMAIN` 或 `DOMAIN-SUFFIX`。
4. 子域名规则和父域名规则不能仅按字符串判断为重复。
5. 冲突时使用本地策略优先级，不依赖来源下载顺序。
6. 生成结果必须通过 YAML、规则类型、关键命中和数量变化检查。
7. 任一上游失败时保留上一版稳定结果，不生成空规则集。
8. 每次生成记录来源 URL、版本、哈希、更新时间和规则数量。
9. 规则仓库不保存节点 UUID、Reality 凭据、SSH 凭据或订阅令牌。

## 7. 必测命中案例

```text
guzzoni.apple.com                         → 🍎 AppleFlow Siri
siri.apple.com                            → 🍎 AppleFlow Siri
issuer.apple.com                          → 🍎 AppleFlow AI
ropes.apple.com                           → 🍎 AppleFlow AI
mask.icloud.com                           → 🍎 AppleFlow AI
ss-cleanup-proxy-prod.us-east-1m.app.apple.com → 🍎 AppleFlow AI
openai.com                                → 💬 Ai平台
chatgpt.com                               → 💬 Ai平台
广告域名                                   → 🛑 广告拦截
隐私跟踪域名                               → 🛡️ 隐私保护
中国大陆域名                               → 🎯 全球直连
未匹配域名                                 → 🐟 漏网之鱼
```

## 8. 独立工作流与输出

AppleFlow、广告和隐私使用独立的定时工作流和独立输出，不把 DNS/Fake-IP 排除项、广告规则和大陆绕过例外合并成同一个运行时列表。

- `update-appleflow.yml`：抓取 AppleFlow，生成 `AppleFlow-Siri-Direct.yaml`、`AppleFlow-AI-Proxy.yaml` 和 `fake-ip-filter.yaml`。
- `update-ads.yml`：抓取 AWAvenue 和 EasyList，生成 `Ads-Reject.yaml`；只从 AWAvenue 生成 `awavenue-cn-bypass.txt`。
- `update-privacy.yml`：抓取 EasyPrivacy，排除广告集合后生成 `Privacy-Trackers.yaml`。
- `validate.yml`：对所有输出运行格式检查、优先级命中测试和数量变化检查。

工作流可以共用解析库，但每个类别独立提交、独立发布和独立回退。任一上游失败时保留该类别上一次成功的输出。

## 9. 实施顺序

1. 建立来源清单和统一规则格式。
2. 实现 AppleFlow 两个输出集和 Fake-IP 排除项。
3. 实现 AWAvenue + EasyList 广告合并。
4. 独立加载 EasyPrivacy 隐私分类。
5. 合并 AI/OpenAi、国内媒体和国外媒体策略目标。
6. 生成 OpenClash/Mihomo 测试配置。
7. 运行规则命中和配置解析测试。
8. 与当前配置做差异检查后，再决定是否部署到路由器。
