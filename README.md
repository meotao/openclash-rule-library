# OpenClash Rule Library

私有规则库：从多个公开来源抓取规则，统一解析、去重、按优先级生成 OpenClash/Mihomo 输出。

## 当前架构

- AppleFlow Siri：独立输出和独立工作流，策略为 `DIRECT/REJECT`。
- Google：Google 域名和双栈服务 IP 统一进入 `🌐 Google`。域名单独使用随组出站的 DoH，纯 IP 规则扣除官方 Google Cloud 前缀。
- WebRTC 防护：独立 classical Provider，拦截常见 STUN/TURN 端口和 `stun` 域名，动作固定为 `REJECT`，位于内网必要规则之后、业务规则之前。
- AI：普通 AI、OpenAI 和 AppleFlow AI 合并到 `💬 Ai平台`。Google 域名移至 Google 组，微软 AI 与受污染的微软/OneDrive 域名（`login.microsoftonline.com`、`aka.ms`、`onedrive.live.com`）移至 `Ⓜ️ 微软Bing`。
- 微软直连：其余微软服务与 OneDrive 合并输出 `Microsoft-Direct.yaml`，统一进入 `Ⓜ️ 微软直连`。
- 国外媒体：Telegram、国外媒体、Netflix、YouTube、Bahamut 合并，并补充从直连组迁出的受污染/阻断域名（Steam 社区/商店/API/静态资源、`epicgames.dev`、`nintendo.com.au`、`ttmeiju.com`、`sinaapp.com`）。
- 国内媒体：Bilibili、ChinaMedia、NetEaseMusic 合并。
- 广告：AWAvenue + EasyList，输出 `Ads-Reject`。
- 隐私：EasyPrivacy + MIUIPrivacy + PCDN 偷跑域名合并输出 `Privacy-Trackers`。
- 系统防护（HTTPDNS / PCDN）：独立维护分类 `protection`，输出 `HTTPDNS-Reject.yaml`、`PCDN-Reject.yaml` 与供 OpenSurge 外部加载/热更新的 `Protection-Lists.json`。
- 微软 AI 与受污染域名（`Microsoft-AI.yaml`）优先于通用 AI 与 `Microsoft-Direct.yaml`。

## 本地构建

```bash
python3 scripts/build_rules.py --category all
python3 scripts/validate_outputs.py
python3 -m unittest discover -s tests -v
```

按类别构建：

```bash
python3 scripts/build_rules.py --category appleflow
python3 scripts/build_rules.py --category ads
python3 scripts/build_rules.py --category privacy
python3 scripts/build_rules.py --category protection
python3 scripts/build_rules.py --category ai
python3 scripts/build_rules.py --category microsoft
python3 scripts/build_rules.py --category media
```

输出位于 `generated/`。完整配置由 `scripts/integrate_openclash.py` 生成：OpenClash 使用 `/etc/openclash/rule_provider/` 本地 Provider 路径，FlClash 使用配置目录旁的 `ruleset/openclash-rule-library/`。AppleFlow、广告和隐私分别由独立的 GitHub Actions 工作流更新；上游失败时工作流不会提交空输出。

## Public rule distribution

The private build can publish rule-only YAML outputs to `meotao/watchyourlan-ipk-seed-ac2/package/config/` using the `publish-public-rules.yml` workflow. It requires a repository secret named `PUBLIC_RULE_REPO_TOKEN` with write access to the public distribution repository. Full OpenClash/FlClash configurations remain local and can use the public Raw URL base:

```text
https://raw.githubusercontent.com/meotao/watchyourlan-ipk-seed-ac2/main/package/config/
```

升级后的配置引用 `AI-Merged.yaml`、`Google-Domains.yaml`、`Google-IPs.yaml`、`Microsoft-AI.yaml`。发布流程继续生成旧客户端使用的 `AI-All.yaml` 和 `AppleFlow-AI-Proxy.yaml`。仅刷新旧配置的规则提供者不会安装新的策略组和 DNS 策略。
