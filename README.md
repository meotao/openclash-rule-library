# OpenClash Rule Library

私有规则库：从多个公开来源抓取规则，统一解析、去重、按优先级生成 OpenClash/Mihomo 输出。

## 当前架构

- AppleFlow Siri：独立输出和独立工作流，策略为 `DIRECT/REJECT`。
- AppleFlow AI：独立输出和独立策略组，只使用代理节点。
- WebRTC 防护：独立 classical Provider，拦截常见 STUN/TURN 端口和 `stun` 域名，动作固定为 `REJECT`，位于内网必要规则之后、业务规则之前。
- 普通 AI：AI 与 OpenAi 合并到 `💬 Ai平台`。
- 国外媒体：Telegram、国外媒体、Netflix、YouTube、Bahamut 合并。
- 国内媒体：Bilibili、ChinaMedia、NetEaseMusic 合并。
- 广告：AWAvenue + EasyList，输出 `Ads-Reject`。
- 隐私：EasyPrivacy 独立输出 `Privacy-Trackers`。
- Google、Microsoft、GFW 规则保持现有来源和策略不变。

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
python3 scripts/build_rules.py --category ai
python3 scripts/build_rules.py --category media
```

输出位于 `generated/`。完整配置由 `scripts/integrate_openclash.py` 生成：OpenClash 使用 `/etc/openclash/rule_provider/` 本地 Provider 路径，FlClash 使用配置目录旁的 `ruleset/openclash-rule-library/`。AppleFlow、广告和隐私分别由独立的 GitHub Actions 工作流更新；上游失败时工作流不会提交空输出。

## Public rule distribution

The private build can publish rule-only YAML outputs to `meitao/watchyourlan-ipk-seed-ac2/package/config/` using the `publish-public-rules.yml` workflow. It requires a repository secret named `PUBLIC_RULE_REPO_TOKEN` with write access to the public distribution repository. Full OpenClash/FlClash configurations remain local and can use the public Raw URL base:

```text
https://raw.githubusercontent.com/meitao/watchyourlan-ipk-seed-ac2/main/package/config/
```
