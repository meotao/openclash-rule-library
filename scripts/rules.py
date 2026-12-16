from __future__ import annotations

from dataclasses import dataclass
from ipaddress import collapse_addresses, ip_network
from pathlib import Path
import json
import re
import urllib.request

RULE_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6"}
GOOGLE_SOURCES = {"google_domains", "google_ranges", "google_cloud_ranges"}

@dataclass(frozen=True, order=True)
class Rule:
    kind: str
    value: str
    suffix: str = ""

    def line(self) -> str:
        return ",".join(x for x in (self.kind, self.value, self.suffix) if x)

def parse_rules(text: str) -> list[Rule]:
    result: list[Rule] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line in {"payload:", "rules:"}:
            continue
        if line.startswith("- "):
            line = line[2:].strip()
        line = line.split(" #", 1)[0].strip().strip('"\'')
        parts = [part.strip().strip('"\'') for part in line.split(",")]
        if len(parts) < 2 or parts[0] not in RULE_TYPES:
            continue
        suffix = parts[2] if len(parts) > 2 and parts[2] == "no-resolve" else ""
        result.append(Rule(parts[0], parts[1].lower(), suffix))
    return result

def dedupe(rules: list[Rule]) -> list[Rule]:
    return sorted(set(rules))

ADS_SOURCES = ["awavenue_ads", "acl_program_ad", "acl_easylist_cn", "easylist", "cats_adrules"]
PRIVACY_SOURCES = ["easyprivacy", "miui_privacy"]
ADS_SUPPLEMENTAL = [
    Rule("DOMAIN-SUFFIX", "vidoomy.com"),
    Rule("DOMAIN-SUFFIX", "rtbhouse.com"),
    Rule("DOMAIN-SUFFIX", "ctolabperfstats.com"),
    # TV HTTPDNS / ad endpoints confirmed via 192.168.88.175 ADB capture
    Rule("DOMAIN-SUFFIX", "httpdns.bz.mgtv.com"),
    Rule("DOMAIN-SUFFIX", "hasten.qilindianji.com"),
]
ADS_EXCLUDED_DOMAINS = {
    # Domestic TV streaming business/static endpoints falsely blocked by merged adlists
    "policy.video.ptqy.gitv.tv",
    "static-s.iqiyi.com",
}


def filter_excluded_domains(rules: list[Rule], excluded: set[str]) -> list[Rule]:
    result: list[Rule] = []
    for rule in rules:
        if rule.kind == "DOMAIN" and rule.value in excluded:
            continue
        if rule.kind == "DOMAIN-SUFFIX" and any(
            target == rule.value or target.endswith("." + rule.value) for target in excluded
        ):
            continue
        result.append(rule)
    return result
PRIVACY_PCDN_RULES = [
    Rule("DOMAIN-SUFFIX", "apd-pcdnwxstat.teg.tencent-cloud.net"),
    Rule("DOMAIN-SUFFIX", "apd-pcdnwxlogin.teg.tencent-cloud.net"),
    Rule("DOMAIN-SUFFIX", "apd-pcdnwxnat.teg.tencent-cloud.net"),
    Rule("DOMAIN-SUFFIX", "pcdn.teg.tencent-cloud.net"),
    Rule("DOMAIN-SUFFIX", "pcdn.qq.com"),
    Rule("DOMAIN-SUFFIX", "pcdn.video.qq.com"),
    Rule("DOMAIN-SUFFIX", "p2pupdate.gamedl.qq.com"),
    Rule("DOMAIN-SUFFIX", "puncher.dcdn.baidu.com"),
    Rule("DOMAIN-SUFFIX", "puncher-ipv6.dcdn.baidu.com"),
    Rule("DOMAIN-SUFFIX", "pcdn.iqiyi.com"),
    Rule("DOMAIN-SUFFIX", "mcdn.bilivideo.cn"),
    Rule("DOMAIN-SUFFIX", "pcdn.biliapi.net"),
    Rule("DOMAIN-SUFFIX", "p2p.bilivideo.com"),
    Rule("DOMAIN-SUFFIX", "szbdyd.com"),
    Rule("DOMAIN-SUFFIX", "pcdn.yximgs.com"),
    Rule("DOMAIN-SUFFIX", "xycdn.com"),
    Rule("DOMAIN-SUFFIX", "onethingpcs.com"),
    Rule("DOMAIN-SUFFIX", "p2p.huya.com"),
    Rule("DOMAIN-SUFFIX", "pcdn.xmcdn.com"),
    Rule("DOMAIN-SUFFIX", "pcdn.migudm.cn"),
    Rule("DOMAIN-SUFFIX", "pcdn.youku.com"),
    Rule("DOMAIN-SUFFIX", "pcdn.kugou.com"),
    Rule("DOMAIN-SUFFIX", "pcdn.cloud.189.cn"),
]

def write_classical(path: Path, rules: list[Rule], header: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"# {header}", "payload:"]
    lines.extend(f"  - {rule.line()}" for rule in dedupe(rules))
    path.write_text("\n".join(lines) + "\n")

def write_domain_text(path: Path, rules: list[Rule]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    entries = sorted({
        ("+" + "." + rule.value) if rule.kind == "DOMAIN-SUFFIX" else rule.value
        for rule in rules
        if rule.kind in {"DOMAIN", "DOMAIN-SUFFIX"} and rule.value
    })
    path.write_text("\n".join(entries) + "\n")

def fetch(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "openclash-rule-library/0.1"})
    return urllib.request.urlopen(request, timeout=30).read().decode("utf-8", "replace")

def load_manifest(root: Path) -> dict:
    return json.loads((root / "sources.json").read_text())

def read_source(root: Path, name: str, url: str, offline: bool) -> str:
    fixture = root / "fixtures" / f"{name}.txt"
    return fixture.read_text() if offline and fixture.exists() else fetch(url)

def load_sources(root: Path, offline: bool = False, names: set[str] | None = None) -> dict[str, list[Rule]]:
    manifest = load_manifest(root)
    sources: dict[str, list[Rule]] = {}
    for name, item in manifest.items():
        if name in GOOGLE_SOURCES or (names is not None and name not in names):
            continue
        text = read_source(root, name, item["url"], offline)
        parsed = dedupe(parse_rules(text))
        if not parsed:
            raise ValueError(f"empty or unsupported source: {name}")
        sources[name] = parsed
    return sources

def merge(sources: dict[str, list[Rule]], names: list[str]) -> list[Rule]:
    return dedupe([rule for name in names for rule in sources[name]])

def subtract(base: list[Rule], excluded: list[Rule]) -> list[Rule]:
    excluded_set = set(excluded)
    return sorted(rule for rule in base if rule not in excluded_set)

def google_domain_rules(text: str) -> list[Rule]:
    rules = []
    for raw in text.splitlines():
        line = raw.strip().lower()
        if not line or line.startswith("#"):
            continue
        suffix = line.startswith("+.")
        domain = line[2:] if suffix else line
        if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*", domain):
            raise ValueError(f"Unsupported Google domain rule: {raw}")
        rules.append(Rule("DOMAIN-SUFFIX" if suffix else "DOMAIN", domain))
    rules = dedupe(rules)
    if Rule("DOMAIN-SUFFIX", "google.com") not in rules:
        raise ValueError("Google domain list is missing google.com")
    return rules

def google_ip_rules(google_json: str, cloud_json: str) -> list[Rule]:
    def prefixes(text: str):
        return [ip_network(row.get("ipv4Prefix") or row["ipv6Prefix"]) for row in json.loads(text)["prefixes"]]

    google, cloud = prefixes(google_json), prefixes(cloud_json)
    rules = []
    for version, kind in ((4, "IP-CIDR"), (6, "IP-CIDR6")):
        ranges = list(collapse_addresses(net for net in google if net.version == version))
        excluded = list(collapse_addresses(net for net in cloud if net.version == version))
        if not ranges or not excluded:
            raise ValueError(f"Missing IPv{version} prefixes in Google or Google Cloud feed")
        for cloud_range in excluded:
            remaining = []
            for google_range in ranges:
                if google_range.subnet_of(cloud_range):
                    continue
                if cloud_range.subnet_of(google_range):
                    remaining.extend(google_range.address_exclude(cloud_range))
                else:
                    remaining.append(google_range)
            ranges = remaining
        if not ranges:
            raise ValueError(f"No Google service IPv{version} prefixes after Google Cloud exclusion")
        rules.extend(Rule(kind, str(net), "no-resolve") for net in ranges)
    return dedupe(rules)

MICROSOFT_AI = [
    Rule("DOMAIN", "sydney.bing.com"),
    Rule("DOMAIN", "copilot-proxy.githubusercontent.com"),
    Rule("DOMAIN", "copilot-telemetry.githubusercontent.com"),
    Rule("DOMAIN-SUFFIX", "copilot.microsoft.com"),
    Rule("DOMAIN-SUFFIX", "copilot.cloud.microsoft"),
    Rule("DOMAIN-SUFFIX", "githubcopilot.com"),
    Rule("DOMAIN-SUFFIX", "ai.azure.com"),
    Rule("DOMAIN-SUFFIX", "openai.azure.com"),
]

# iCloud Private Relay endpoints must not be routed through overseas AI proxies while
# transparent gateways reject mask.icloud.com; otherwise iOS enters a retry loop.
PRIVATE_RELAY_EXCLUDED = {
    Rule("DOMAIN", "mask.icloud.com"),
    Rule("DOMAIN", "mask-h2.icloud.com"),
    Rule("DOMAIN", "mask-api.icloud.com"),
}

# Low-bandwidth Apple authentication, App Store sign-in/purchase APIs, and overseas
# services routed via 🍎 苹果分流. Bulk download CDNs (iosapps/osxapps.itunes.apple.com,
# aaplimg.com, cdn-apple.com, mzstatic.com) remain in 🍎 苹果直连.
APPLE_PROXY = [
    Rule("DOMAIN", "appleid.apple.com"),
    Rule("DOMAIN", "appleid.cdn-apple.com"),
    Rule("DOMAIN", "auth.itunes.apple.com"),
    Rule("DOMAIN", "bag.itunes.apple.com"),
    Rule("DOMAIN", "buy.itunes.apple.com"),
    Rule("DOMAIN", "client-api.itunes.apple.com"),
    Rule("DOMAIN", "gsa.apple.com"),
    Rule("DOMAIN", "gsas.apple.com"),
    Rule("DOMAIN", "gsp64-ssl.ls.apple.com"),
    Rule("DOMAIN", "idmsa.apple.com"),
    Rule("DOMAIN", "init.itunes.apple.com"),
    Rule("DOMAIN", "mzstorekit-sb.itunes.apple.com"),
    Rule("DOMAIN", "mzstorekit.itunes.apple.com"),
    Rule("DOMAIN", "pd.itunes.apple.com"),
    Rule("DOMAIN", "play.itunes.apple.com"),
    Rule("DOMAIN", "se-edge.itunes.apple.com"),
    Rule("DOMAIN", "search.itunes.apple.com"),
    Rule("DOMAIN", "su.itunes.apple.com"),
    Rule("DOMAIN", "upp.itunes.apple.com"),
    Rule("DOMAIN", "xp.apple.com"),
    Rule("DOMAIN-KEYWORD", "-buy.itunes.apple.com"),
    Rule("DOMAIN-SUFFIX", "apple.news"),
    Rule("DOMAIN-SUFFIX", "apps.apple.com"),
    Rule("DOMAIN-SUFFIX", "appstore.com"),
    Rule("DOMAIN-SUFFIX", "lookup-api.apple.com"),
    Rule("DOMAIN-SUFFIX", "tv.apple.com"),
]

# Overly broad non-Apple shared domains in upstream ACL4SSR Apple.list.
APPLE_DIRECT_EXCLUDED = {
    Rule("DOMAIN-SUFFIX", "akadns.net"),
    Rule("DOMAIN-SUFFIX", "crashlytics.com"),
}

def apple_ai_rules(rules: list[Rule]) -> list[Rule]:
    return sorted(rule for rule in dedupe(rules) if rule not in PRIVATE_RELAY_EXCLUDED)

def apple_proxy_rules() -> list[Rule]:
    return dedupe(APPLE_PROXY)

def apple_direct_rules(upstream_apple: list[Rule], siri: list[Rule]) -> list[Rule]:
    excluded = APPLE_DIRECT_EXCLUDED | set(APPLE_PROXY)
    return sorted(rule for rule in dedupe(upstream_apple + siri) if rule not in excluded)

def merged_ai_rules(ai: list[Rule], appleflow: list[Rule], google: list[Rule]) -> list[Rule]:
    dedicated = google + MICROSOFT_AI
    exact = {rule.value for rule in dedicated if rule.kind == "DOMAIN"}
    suffixes = {rule.value for rule in dedicated if rule.kind == "DOMAIN-SUFFIX"}
    retired = {Rule("DOMAIN-KEYWORD", "antigravity"), Rule("IP-CIDR", "34.8.0.0/16", "no-resolve")} | PRIVATE_RELAY_EXCLUDED
    return [
        rule for rule in dedupe(ai + appleflow)
        if rule not in retired
        and not (rule.kind == "DOMAIN" and rule.value in exact)
        and not (
            rule.kind in {"DOMAIN", "DOMAIN-SUFFIX"}
            and any(rule.value == suffix or rule.value.endswith("." + suffix) for suffix in suffixes)
        )
    ]

def generate(root: Path, offline: bool = False, category: str = "all") -> dict[str, int]:
    groups = {
        "appleflow": {"appleflow_siri", "appleflow_pcc", "appleflow_ai_ext", "apple"},
        "apple": {"appleflow_siri", "apple"},
        "ads": set(ADS_SOURCES),
        "privacy": set(PRIVACY_SOURCES) | set(ADS_SOURCES),
        "ai": {"ai", "openai", "appleflow_pcc", "appleflow_ai_ext"},
        "media": {"telegram", "proxy_media", "netflix", "youtube", "bahamut", "bilibili_hmt", "bilibili", "china_media", "netease_music"},
    }
    needed = None if category == "all" else groups[category]
    sources = load_sources(root, offline=offline, names=needed)
    generated = root / "generated"
    generated.mkdir(exist_ok=True)
    outputs: dict[str, list[Rule]] = {}
    if category in ("all", "appleflow"):
        siri = merge(sources, ["appleflow_siri"])
        pcc = apple_ai_rules(merge(sources, ["appleflow_pcc"]))
        outputs["AppleFlow-Siri-Direct.yaml"] = siri
        outputs["AppleFlow-AI-Proxy.yaml"] = apple_ai_rules(merge(sources, ["appleflow_pcc", "appleflow_ai_ext"]))
        fake_ip_domains = [rule for rule in siri + pcc if rule.kind in {"DOMAIN", "DOMAIN-SUFFIX"}]
        fake_ip_values = [rule.value if rule.kind == "DOMAIN" else "+." + rule.value for rule in dedupe(fake_ip_domains)]
        fake_ip_values.append("+.push.apple.com")
        (generated / "fake-ip-filter.yaml").write_text("# Generated AppleFlow Fake-IP exclusions\nfake-ip-filter:\n" + "".join(f"  - {value}\n" for value in sorted(set(fake_ip_values))))
    if category in ("all", "appleflow", "apple"):
        siri = merge(sources, ["appleflow_siri"])
        outputs["Apple-Proxy.yaml"] = apple_proxy_rules()
        outputs["Apple-Direct.yaml"] = apple_direct_rules(sources["apple"], siri)
    if category in ("all", "ads"):
        ads = filter_excluded_domains(dedupe(merge(sources, ADS_SOURCES) + ADS_SUPPLEMENTAL), ADS_EXCLUDED_DOMAINS)
        outputs["Ads-Reject.yaml"] = ads
        write_domain_text(generated / "Ads-Reject.domains.txt", ads)
        avenue = [rule for rule in sources["awavenue_ads"] if rule.kind in {"DOMAIN", "DOMAIN-SUFFIX"}]
        (generated / "awavenue-cn-bypass.txt").write_text("\n".join(rule.line() for rule in avenue) + "\n")
    if category in ("all", "privacy"):
        ads = filter_excluded_domains(dedupe(merge(sources, ADS_SOURCES) + ADS_SUPPLEMENTAL), ADS_EXCLUDED_DOMAINS)
        privacy = filter_excluded_domains(
            dedupe(subtract(merge(sources, PRIVACY_SOURCES), ads) + PRIVACY_PCDN_RULES),
            ADS_EXCLUDED_DOMAINS,
        )
        outputs["Privacy-Trackers.yaml"] = privacy
        write_domain_text(generated / "Privacy-Trackers.domains.txt", privacy)
    if category in ("all", "ai"):
        supplemental_rules = [
            Rule("DOMAIN-SUFFIX", "clau.de"),
            Rule("DOMAIN", "us5.datadoghq.com"),
            Rule("DOMAIN", "fcmtoken.googleapis.com"),
            Rule("DOMAIN-SUFFIX", "siftscience.com"),
            Rule("IP-CIDR", "34.8.0.0/16", "no-resolve"),
            Rule("DOMAIN-SUFFIX", "modelcontextprotocol.io"),
            Rule("DOMAIN-KEYWORD", "browser-intake"),
            Rule("DOMAIN-SUFFIX", "datadoghq.com"),
            Rule("DOMAIN-SUFFIX", "growthbook.io"),
            Rule("DOMAIN-SUFFIX", "usefathom.com"),
            Rule("DOMAIN-SUFFIX", "stripe.network"),
            Rule("DOMAIN-SUFFIX", "stripecdn.com"),
            Rule("DOMAIN-SUFFIX", "segment.io"),
            Rule("DOMAIN-SUFFIX", "withpersona.com"),
            Rule("DOMAIN-SUFFIX", "intercomassets.com"),
            Rule("DOMAIN-SUFFIX", "hcaptcha.com"),
            Rule("DOMAIN-SUFFIX", "gemini.google"),
        ]
        ai = merge(sources, ["ai", "openai"]) + supplemental_rules
        manifest = load_manifest(root)
        google = {name: read_source(root, name, manifest[name]["url"], offline) for name in GOOGLE_SOURCES}
        google_domains = google_domain_rules(google["google_domains"])
        appleflow = merge(sources, ["appleflow_pcc", "appleflow_ai_ext"])
        outputs["AI-All.yaml"] = ai
        outputs["AI-Merged.yaml"] = merged_ai_rules(ai, appleflow, google_domains)
        outputs["Google-Domains.yaml"] = google_domains
        outputs["Google-IPs.yaml"] = google_ip_rules(google["google_ranges"], google["google_cloud_ranges"])
        outputs["Microsoft-AI.yaml"] = MICROSOFT_AI
    if category in ("all", "media"):
        outputs["Foreign-Media.yaml"] = merge(sources, ["telegram", "proxy_media", "netflix", "youtube", "bahamut"])
        outputs["Domestic-Media.yaml"] = merge(sources, ["bilibili_hmt", "bilibili", "china_media", "netease_music"])
    for filename, rules in outputs.items():
        write_classical(generated / filename, rules, f"Generated by openclash-rule-library: {filename}")
    return {filename: len(dedupe(rules)) for filename, rules in outputs.items()}
