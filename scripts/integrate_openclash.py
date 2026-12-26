#!/usr/bin/env python3
from __future__ import annotations

import argparse
import re
from pathlib import Path

KEEP_PROVIDERS = {
    "LocalAreaNetwork", "UnBan", "SteamCN",
    "Bing", "Epic", "Origin", "Sony",
    "Steam", "Nintendo", "ProxyGFWlist", "ChinaDomain", "ChinaCompanyIp", "Download",
}
GENERATED_PROVIDERS = {
    "WebRTCGuard": ("webrtc-guard.yaml", "yaml"),
    "AdsReject": ("Ads-Reject.yaml", "yaml"),
    "PrivacyTrackers": ("Privacy-Trackers.yaml", "yaml"),
    "GoogleDomains": ("Google-Domains.yaml", "yaml"),
    "GoogleIPs": ("Google-IPs.yaml", "yaml"),
    "MicrosoftAI": ("Microsoft-AI.yaml", "yaml"),
    "MicrosoftDirect": ("Microsoft-Direct.yaml", "yaml"),
    "AIAll": ("AI-Merged.yaml", "yaml"),
    "AppleProxy": ("Apple-Proxy.yaml", "yaml"),
    "AppleDirect": ("Apple-Direct.yaml", "yaml"),
    "ForeignMedia": ("Foreign-Media.yaml", "yaml"),
    "DomesticMedia": ("Domestic-Media.yaml", "yaml"),
}


def block_between(text: str, start: str, end: str) -> tuple[str, str, str]:
    a = text.index(start)
    b = text.index(end, a)
    return text[:a], text[a:b], text[b:]


def group_block(existing: str = "") -> str:
    server_groups = ["🖥️ Hhost服务器", "🖥️ DMIT服务器"]
    if all(f"\n- name: {name}\n" in existing for name in server_groups):
        entries = re.split(r"(?m)(?=^- name: )", existing)
        obsolete = {
            "🍎 AppleFlow AI", "🍎 AppleFlow Siri", "🍎 苹果服务", "🍎 苹果分流", "🍎 苹果直连",
            "📢 谷歌FCM", "🌐 Google",
            "Ⓜ️ 微软服务", "Ⓜ️ 微软云盘", "Ⓜ️ 微软直连",
        }
        kept = [entry for entry in entries if entry.split("\n", 1)[0].removeprefix("- name: ") not in obsolete]
        groups = "".join(kept).replace("https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204")
        for name in obsolete - {"🌐 Google", "🍎 苹果分流", "🍎 苹果直连", "Ⓜ️ 微软直连"}:
            groups = groups.replace(f"  - {name}\n", "")
        google = "- name: 🌐 Google\n  type: select\n  proxies:\n" + "".join(f"  - {name}\n" for name in server_groups)
        ms_direct = (
            "- name: Ⓜ️ 微软直连\n  type: select\n  proxies:\n"
            "  - DIRECT\n  - ♻️ 自动选择\n  - 🖥️ DMIT服务器\n  - 🖥️ Hhost服务器\n  - 🚀 手动切换\n"
        )
        apple_proxy = (
            "- name: 🍎 苹果分流\n  type: select\n  proxies:\n"
            "  - ♻️ 自动选择\n  - 🖥️ DMIT服务器\n  - 🖥️ Hhost服务器\n  - 🚀 手动切换\n  - DIRECT\n"
        )
        apple_direct = (
            "- name: 🍎 苹果直连\n  type: select\n  proxies:\n"
            "  - DIRECT\n  - ♻️ 自动选择\n  - 🖥️ DMIT服务器\n  - 🖥️ Hhost服务器\n  - 🚀 手动切换\n"
        )
        if "\n- name: 💬 Ai平台\n" in groups:
            groups = groups.replace("- name: 💬 Ai平台\n", google + "- name: 💬 Ai平台\n", 1)
        else:
            groups = groups.rstrip("\n") + "\n" + google
        if "\n- name: GLOBAL\n" in groups:
            groups = groups.replace("- name: GLOBAL\n", ms_direct + apple_proxy + apple_direct + "- name: GLOBAL\n", 1)
        else:
            groups = groups.rstrip("\n") + "\n" + ms_direct + apple_proxy + apple_direct
        if "\n- name: GLOBAL\n  type: select\n  proxies:\n" in groups:
            for name in ("Ⓜ️ 微软直连", "🍎 苹果直连", "🍎 苹果分流", "🌐 Google"):
                if f"  - {name}\n" not in groups:
                    groups = groups.replace("- name: GLOBAL\n  type: select\n  proxies:\n", f"- name: GLOBAL\n  type: select\n  proxies:\n  - {name}\n", 1)
        return groups
    nodes = """  - DMIT-ipv4
  - DMIT-ipv6
  - Hhost-ipv4
  - Hhost-ipv6-1
  - Hhost-ipv6-2"""
    auto = """- name: ♻️ 自动选择
  type: url-test
  url: https://cp.cloudflare.com/generate_204
  interval: 300
  tolerance: 50
  proxies:
%s""" % nodes
    manual = """- name: 🚀 手动切换
  type: select
  proxies:
%s""" % nodes
    select_groups = [
        ("🌐 Google", ["♻️ 自动选择", "🚀 手动切换"]),
        ("💬 Ai平台", ["♻️ 自动选择", "🚀 手动切换", "DIRECT"]),
        ("🍎 苹果分流", ["♻️ 自动选择", "🚀 手动切换", "DIRECT"]),
        ("🍎 苹果直连", ["DIRECT", "♻️ 自动选择", "🚀 手动切换"]),
        ("🌍 国外媒体", ["♻️ 自动选择", "🚀 手动切换", "DIRECT"]),
        ("🌏 国内媒体", ["DIRECT", "♻️ 自动选择", "🚀 手动切换"]),
        ("🛑 广告拦截", ["REJECT", "DIRECT"]),
        ("🛡️ 隐私保护", ["REJECT", "DIRECT"]),
        ("🐟 漏网之鱼", ["♻️ 自动选择", "🚀 手动切换", "DIRECT"]),
        ("🎯 全球直连", ["DIRECT", "♻️ 自动选择", "🚀 手动切换"]),
        ("Ⓜ️ 微软Bing", ["♻️ 自动选择", "🚀 手动切换", "DIRECT"]),
        ("Ⓜ️ 微软直连", ["DIRECT", "♻️ 自动选择", "🚀 手动切换"]),
        ("🎮 游戏平台", ["DIRECT", "♻️ 自动选择", "🚀 手动切换"]),
    ]
    pieces = ["proxy-groups:", auto, manual]
    for name, proxies in select_groups:
        pieces.extend([f"- name: {name}", "  type: select", "  proxies:"])
        pieces.extend(f"  - {proxy}" for proxy in proxies)
    global_proxies = [
        "♻️ 自动选择", "🚀 手动切换", "🌐 Google", "💬 Ai平台", "🍎 苹果分流", "🍎 苹果直连",
        "🌍 国外媒体", "🌏 国内媒体", "🛑 广告拦截", "🛡️ 隐私保护",
        "🎯 全球直连", "🐟 漏网之鱼", "Ⓜ️ 微软Bing", "Ⓜ️ 微软直连",
        "🎮 游戏平台", "DIRECT",
    ]
    pieces.extend(["- name: GLOBAL", "  type: select", "  proxies:"])
    pieces.extend(f"  - {proxy}" for proxy in global_proxies)
    return "\n".join(pieces) + "\n"


def rule_block() -> str:
    rules = [
        "RULE-SET,LocalAreaNetwork,🎯 全球直连",
        "AND,((RULE-SET,UnBan),(RULE-SET,GoogleDomains)),🌐 Google",
        "RULE-SET,UnBan,🎯 全球直连",
        "RULE-SET,WebRTCGuard,REJECT",
        "RULE-SET,AdsReject,🛑 广告拦截",
        "RULE-SET,PrivacyTrackers,🛡️ 隐私保护",
        "RULE-SET,GoogleDomains,🌐 Google",
        "RULE-SET,MicrosoftAI,Ⓜ️ 微软Bing",
        "RULE-SET,AIAll,💬 Ai平台",
        "RULE-SET,SteamCN,🎯 全球直连",
        "RULE-SET,Bing,Ⓜ️ 微软Bing",
        "RULE-SET,MicrosoftDirect,Ⓜ️ 微软直连",
        "RULE-SET,AppleProxy,🍎 苹果分流",
        "RULE-SET,AppleDirect,🍎 苹果直连",
        "RULE-SET,ForeignMedia,🌍 国外媒体",
        "RULE-SET,DomesticMedia,🌏 国内媒体",
        "RULE-SET,Epic,🎮 游戏平台",
        "RULE-SET,Origin,🎮 游戏平台",
        "RULE-SET,Sony,🎮 游戏平台",
        "RULE-SET,Steam,🎮 游戏平台",
        "RULE-SET,Nintendo,🎮 游戏平台",
        "RULE-SET,ProxyGFWlist,♻️ 自动选择",
        "RULE-SET,ChinaDomain,🎯 全球直连",
        "RULE-SET,ChinaCompanyIp,🎯 全球直连",
        "RULE-SET,Download,🎯 全球直连",
        "AND,((NOT,((DOMAIN-REGEX,.+))),(RULE-SET,GoogleIPs,no-resolve)),🌐 Google",
        "GEOIP,cn,🎯 全球直连,no-resolve",
        "MATCH,🐟 漏网之鱼",
    ]
    return "rules:\n" + "\n".join(f"- {rule}" for rule in rules) + "\n"


def existing_provider_blocks(block: str) -> dict[str, str]:
    body = block.split("\n", 1)[1]
    matches = list(re.finditer(r"(?m)^  ([^\n:]+):\n", body))
    result = {}
    for i, match in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(body)
        result[match.group(1)] = "  " + body[match.start():end].lstrip()
    return result


def provider_block(name: str, filename: str, fmt: str, provider_root: str, provider_mode: str, provider_base_url: str) -> str:
    root = provider_root.rstrip("/")
    if provider_mode == "http":
        base = (
            "https://raw.githubusercontent.com/ryuu-restart/agent-route/release/mihomo"
            if name == "WebRTCGuard"
            else provider_base_url.rstrip("/")
        )
        return f"  {name}:\n    type: http\n    behavior: classical\n    format: {fmt}\n    path: {root}/{filename}\n    url: {base}/{filename}\n    interval: 86400\n    proxy: ♻️ 自动选择\n"
    return f"  {name}:\n    type: file\n    behavior: classical\n    format: {fmt}\n    path: {root}/{filename}\n"


def providers_block(original: str, provider_root: str, provider_mode: str, provider_base_url: str) -> str:
    _, old_block, _ = block_between(original, "rule-providers:", "\u0000") if "\u0000" in original else ("", original[original.index("rule-providers:"):], "")
    blocks = existing_provider_blocks(old_block)
    lines = ["rule-providers:"]
    for name in KEEP_PROVIDERS:
        if name in blocks:
            lines.append(blocks[name].rstrip("\n"))
    for name, (filename, fmt) in GENERATED_PROVIDERS.items():
        lines.append(provider_block(name, filename, fmt, provider_root, provider_mode, provider_base_url).rstrip("\n"))
    return "\n".join(lines) + "\n"


def fake_ip_block(text: str, generated: Path) -> str:
    fake = generated.read_text().splitlines()
    values = [line for line in fake if line.startswith("  - ")]
    prefix, old, suffix = block_between(text, "  fake-ip-filter:\n", "  default-nameserver:")
    local = ["  - +.lan", "  - +.local", "  - +.localhost", "  - +.home.arpa"]
    return prefix + "  fake-ip-filter:\n" + "\n".join(local + values) + "\n" + suffix


def google_dns_policy(text: str) -> str:
    dns = re.search(r"(?ms)^dns:[ \t]*\n.*?(?=^[^\s#]|\Z)", text)
    if dns is None:
        raise ValueError("Baseline is missing the DNS block")
    block = dns.group()
    block, count = re.subn(r"(?m)^  respect-rules:[^\n]*", "  respect-rules: true", block)
    if count == 0:
        block = block.replace("dns:\n", "dns:\n  respect-rules: true\n", 1)
    mapping = re.search(r"(?m)^  nameserver-policy:[ \t]*([^\n]*)\n", block)
    if mapping and mapping[1].strip() not in {"", "{}"} and not mapping[1].lstrip().startswith("#"):
        raise ValueError("Expected a block-style DNS nameserver-policy mapping")
    policy = '    "rule-set:GoogleDomains": ["https://1.1.1.1/dns-query#🌐 Google", "https://8.8.8.8/dns-query#🌐 Google"]\n'
    block = re.sub(r'''(?m)^    ["']?rule-set:GoogleDomains["']?:[^\n]*\n(?:(?:^      |^    - )[^\n]*\n)*''', "", block)
    if mapping:
        block = re.sub(r"(?m)^  nameserver-policy:[^\n]*\n", "  nameserver-policy:\n" + policy, block, count=1)
    else:
        block = block.rstrip("\n") + "\n  nameserver-policy:\n" + policy
    return text[:dns.start()] + block + text[dns.end():]


def integrate(baseline: Path, output: Path, generated: Path, provider_root: str, provider_mode: str, provider_base_url: str) -> None:
    original = baseline.read_text()
    prefix, groups, _ = block_between(original, "proxy-groups:\n", "rules:\n")
    new = prefix + group_block(groups) + rule_block() + providers_block(original, provider_root, provider_mode, provider_base_url)
    new = google_dns_policy(fake_ip_block(new, generated / "fake-ip-filter.yaml"))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(new)

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--generated", required=True, type=Path)
    parser.add_argument("--provider-root", default="./")
    parser.add_argument("--provider-mode", choices=["file", "http"], default="file")
    parser.add_argument("--provider-base-url", default="")
    args = parser.parse_args()
    if args.provider_mode == "http" and not args.provider_base_url:
        parser.error("--provider-base-url is required when --provider-mode=http")
    integrate(args.baseline, args.output, args.generated, args.provider_root, args.provider_mode, args.provider_base_url)
    print(args.output)

if __name__ == "__main__":
    main()
