from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Network, collapse_addresses, ip_network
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
    # TV HTTPDNS / OTT ad endpoints confirmed via 192.168.88.175 ADB capture
    Rule("DOMAIN-SUFFIX", "httpdns.bz.mgtv.com"),
    Rule("DOMAIN-SUFFIX", "hasten.qilindianji.com"),
    Rule("DOMAIN-SUFFIX", "lives.l.aiseet.atianqi.com"),
    Rule("DOMAIN-SUFFIX", "livep.l.aiseet.atianqi.com"),
    Rule("DOMAIN-SUFFIX", "xsgdt.play.aiseet.atianqi.com"),
    Rule("DOMAIN-SUFFIX", "rpt-gdt.play.aiseet.atianqi.com"),
    Rule("DOMAIN-SUFFIX", "p-l.play.aiseet.atianqi.com"),
    Rule("DOMAIN-SUFFIX", "news-l.play.aiseet.atianqi.com"),
    Rule("DOMAIN-SUFFIX", "vgdt.gtimg.cn"),
    Rule("DOMAIN-SUFFIX", "t.in-neo.cn"),
]
ADS_EXCLUDED_DOMAINS = {
    # Domestic TV streaming business/static endpoints falsely blocked by merged adlists
    "policy.video.ptqy.gitv.tv",
    "static-s.iqiyi.com",
    # Apple News event endpoints needed for home/Sports feed loading (iadsdk stays blocked)
    "news-events.apple.com",
    "news-sports-events.apple.com",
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
    # OTT TV PCDN NAT-puncher & signaling domains confirmed via 192.168.88.175 ADB capture
    Rule("DOMAIN-SUFFIX", "stun.play.aiseet.atianqi.com"),
    Rule("DOMAIN-SUFFIX", "punch-p2p.play.aiseet.atianqi.com"),
    Rule("DOMAIN-SUFFIX", "signal.api.mgtv.com"),
    Rule("DOMAIN-SUFFIX", "signal2.api.mgtv.com"),
]

# Curated low-false-positive App HTTPDNS domains & dedicated IPv4 endpoints
# (independently maintained & published as HTTPDNS-Reject.yaml + Protection-Lists.json
# so OpenSurge routers can hot-update bare HTTPDNS IPs without binary recompilation).
HTTPDNS_DOMAINS = [
    "httpdns.bz.mgtv.com",
    "httpdns.aliyuncs.com",
    "httpdns-api.aliyuncs.com",
    "httpdns-sc.aliyuncs.com",
    "httpdns.alicdn.com",
    "httpdns.danuoyi.tbcache.com",
    "httpdns.baidubce.com",
    "httpdns.bilivideo.com",
    "httpdns.biliapi.net",
    "httpdns.n.netease.com",
    "httpdns.music.163.com",
    "doh.ptqy.gitv.tv",
    "httpdns.meituan.com",
    "httpdns.kwd.inkuai.com",
    "httpdns.volcengineapi.com",
    "httpdns.push.oppomobile.com",
]

HTTPDNS_IPV4_CIDRS = [
    "203.107.1.0/24",
    "119.29.29.98/32",
    "119.29.29.99/32",
    "180.76.76.200/32",
    "101.42.123.128/32",
    "101.42.126.197/32",
]

HTTPDNS_RULES = [
    *[Rule("DOMAIN-SUFFIX", domain) for domain in HTTPDNS_DOMAINS],
    *[Rule("IP-CIDR", cidr, "no-resolve") for cidr in HTTPDNS_IPV4_CIDRS],
]

PROTECTION_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
PROTECTION_IPV4_CIDR_RE = re.compile(
    r"^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}/(?:[89]|[12][0-9]|3[0-2])$"
)
MAX_PROTECTION_ENTRIES = 2048
MAX_PROTECTION_JSON_BYTES = 131072
NON_PUBLIC_IPV4_PREFIXES = tuple(
    IPv4Network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)


def _validate_protection_domain(domain: str) -> str:
    if not isinstance(domain, str):
        raise ValueError(f"invalid protection domain type: {domain!r}")
    norm = domain.strip().lower()
    if len(norm) == 0 or len(norm) > 253 or not PROTECTION_HOSTNAME_RE.fullmatch(norm):
        raise ValueError(f"invalid protection domain: {domain!r}")
    if any(target == norm or target.endswith("." + norm) for target in ADS_EXCLUDED_DOMAINS):
        raise ValueError(f"protection domain conflicts with whitelist: {domain!r}")
    return norm


def _validate_protection_ipv4_cidr(cidr: str) -> str:
    if not isinstance(cidr, str):
        raise ValueError(f"invalid protection IPv4 CIDR type: {cidr!r}")
    norm = cidr.strip()
    if not PROTECTION_IPV4_CIDR_RE.fullmatch(norm):
        raise ValueError(f"invalid canonical IPv4 CIDR syntax: {cidr!r}")
    net = IPv4Network(norm, strict=True)
    if net.prefixlen < 8 or any(net.overlaps(blocked) for blocked in NON_PUBLIC_IPV4_PREFIXES):
        raise ValueError(f"protection IPv4 CIDR must be public routable (/8..32): {cidr!r}")
    return str(net)


def validate_protection_lists_doc(doc: dict) -> dict:
    if not isinstance(doc, dict):
        raise ValueError("protection lists document must be a JSON object")
    extra_top = set(doc.keys()) - {"version", "httpdns", "pcdn"}
    if extra_top:
        raise ValueError(f"unknown protection lists keys: {sorted(extra_top)}")
    ver = doc.get("version")
    if type(ver) is not int or ver != 1:
        raise ValueError("protection lists requires integer version=1")
    if "httpdns" not in doc and "pcdn" not in doc:
        raise ValueError("protection lists requires at least one of httpdns or pcdn")
    out: dict = {"version": 1}
    if "httpdns" in doc:
        httpdns = doc["httpdns"]
        if not isinstance(httpdns, dict):
            raise ValueError("httpdns section must be a non-null object")
        extra_h = set(httpdns.keys()) - {"domains", "ipv4_cidrs"}
        if extra_h:
            raise ValueError(f"unknown httpdns keys: {sorted(extra_h)}")
        raw_domains = httpdns.get("domains", [])
        raw_cidrs = httpdns.get("ipv4_cidrs", [])
        if not isinstance(raw_domains, list) or not isinstance(raw_cidrs, list):
            raise ValueError("httpdns.domains and httpdns.ipv4_cidrs must be arrays")
        if len(raw_domains) > MAX_PROTECTION_ENTRIES or len(raw_cidrs) > MAX_PROTECTION_ENTRIES:
            raise ValueError(f"httpdns lists exceed {MAX_PROTECTION_ENTRIES} entries")
        domains = sorted({_validate_protection_domain(d) for d in raw_domains})
        cidrs = sorted({_validate_protection_ipv4_cidr(c) for c in raw_cidrs})
        if not domains and not cidrs:
            raise ValueError("httpdns section must contain at least one domain or ipv4_cidr")
        out["httpdns"] = {"domains": domains, "ipv4_cidrs": cidrs}
    if "pcdn" in doc:
        pcdn = doc["pcdn"]
        if not isinstance(pcdn, dict):
            raise ValueError("pcdn section must be a non-null object")
        extra_p = set(pcdn.keys()) - {"domains"}
        if extra_p:
            raise ValueError(f"unknown pcdn keys: {sorted(extra_p)}")
        raw_domains = pcdn.get("domains")
        if not isinstance(raw_domains, list):
            raise ValueError("pcdn.domains must be a non-null array")
        if len(raw_domains) > MAX_PROTECTION_ENTRIES:
            raise ValueError(f"pcdn.domains exceeds {MAX_PROTECTION_ENTRIES} entries")
        domains = sorted({_validate_protection_domain(d) for d in raw_domains})
        if not domains:
            raise ValueError("pcdn.domains must be non-empty")
        out["pcdn"] = {"domains": domains}
    encoded = (json.dumps(out, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    if len(encoded) > MAX_PROTECTION_JSON_BYTES:
        raise ValueError(f"protection lists JSON exceeds {MAX_PROTECTION_JSON_BYTES} bytes")
    return out


def build_protection_lists_doc() -> dict:
    return validate_protection_lists_doc({
        "version": 1,
        "httpdns": {
            "domains": list(HTTPDNS_DOMAINS),
            "ipv4_cidrs": list(HTTPDNS_IPV4_CIDRS),
        },
        "pcdn": {
            "domains": [r.value for r in PRIVACY_PCDN_RULES],
        },
    })


def write_protection_lists_json(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")


# OTT TV pure telemetry/reporting endpoints (zero playback impact)
PRIVACY_TV_TELEMETRY_RULES = [
    Rule("DOMAIN-SUFFIX", "sdk-e.play.aiseet.atianqi.com"),
    Rule("DOMAIN-SUFFIX", "htrace.play.aiseet.atianqi.com"),
    Rule("DOMAIN-SUFFIX", "dp3.play.aiseet.atianqi.com"),
    Rule("DOMAIN-SUFFIX", "new-otheve.play.aiseet.atianqi.com"),
    Rule("DOMAIN-SUFFIX", "new-othstr.play.aiseet.atianqi.com"),
    Rule("DOMAIN-SUFFIX", "creport-start.play.aiseet.atianqi.com"),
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

# Polluted or ISP-hijacked Microsoft / OneDrive endpoints routed via Ⓜ️ 微软Bing.
MICROSOFT_BING_POLLUTED = [
    Rule("DOMAIN-SUFFIX", "login.microsoftonline.com"),
    Rule("DOMAIN-SUFFIX", "aka.ms"),
    Rule("DOMAIN-SUFFIX", "onedrive.live.com"),
]

# Entries excluded from Ⓜ️ 微软直连 because they are routed via Ⓜ️ 微软Bing.
MICROSOFT_DIRECT_EXCLUDED = set(MICROSOFT_AI) | set(MICROSOFT_BING_POLLUTED) | {
    Rule("DOMAIN-SUFFIX", "bing.com"),
}

# Polluted or SNI/TCP-blocked domains moved from direct groups (Steam/Epic/Nintendo/ChinaDomain)
# into Foreign-Media.yaml (🌍 国外媒体, which precedes game and ChinaDomain rules).
FOREIGN_MEDIA_SUPPLEMENTAL = [
    Rule("DOMAIN-SUFFIX", "steamcommunity.com"),
    Rule("DOMAIN", "store.steampowered.com"),
    Rule("DOMAIN", "api.steampowered.com"),
    Rule("DOMAIN", "shared.fastly.steamstatic.com"),
    Rule("DOMAIN-SUFFIX", "epicgames.dev"),
    Rule("DOMAIN-SUFFIX", "nintendo.com.au"),
    Rule("DOMAIN-SUFFIX", "ttmeiju.com"),
    Rule("DOMAIN-SUFFIX", "sinaapp.com"),
]


def microsoft_bing_rules() -> list[Rule]:
    return dedupe(MICROSOFT_AI + MICROSOFT_BING_POLLUTED)


def microsoft_direct_rules(microsoft: list[Rule], onedrive: list[Rule]) -> list[Rule]:
    return sorted(rule for rule in dedupe(microsoft + onedrive) if rule not in MICROSOFT_DIRECT_EXCLUDED)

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
    Rule("DOMAIN", "configuration.apple.com"),
    Rule("DOMAIN", "gateway.icloud.com"),
    Rule("DOMAIN", "gsa.apple.com"),
    Rule("DOMAIN", "gsas.apple.com"),
    Rule("DOMAIN", "gsp64-ssl.ls.apple.com"),
    Rule("DOMAIN", "idmsa.apple.com"),
    Rule("DOMAIN", "init.itunes.apple.com"),
    Rule("DOMAIN", "mzstorekit-sb.itunes.apple.com"),
    Rule("DOMAIN", "mzstorekit.itunes.apple.com"),
    Rule("DOMAIN", "news-app.apple.com"),
    Rule("DOMAIN", "news-assets.apple.com"),
    Rule("DOMAIN", "news-client-search.apple.com"),
    Rule("DOMAIN", "news-client.apple.com"),
    Rule("DOMAIN", "news-edge.apple.com"),
    Rule("DOMAIN", "news-events.apple.com"),
    Rule("DOMAIN", "news-sports-events.apple.com"),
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
    Rule("DOMAIN-SUFFIX", "ls.apple.com"),
    Rule("DOMAIN-SUFFIX", "smoot.apple.com"),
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
    dedicated = google + microsoft_bing_rules()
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
        "protection": set(),
        "ai": {"ai", "openai", "appleflow_pcc", "appleflow_ai_ext"},
        "microsoft": {"microsoft", "onedrive"},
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
        siri_direct = [rule for rule in siri if rule not in set(APPLE_PROXY)]
        fake_ip_domains = [rule for rule in siri_direct + pcc if rule.kind in {"DOMAIN", "DOMAIN-SUFFIX"}]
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
            dedupe(subtract(merge(sources, PRIVACY_SOURCES), ads) + PRIVACY_PCDN_RULES + PRIVACY_TV_TELEMETRY_RULES),
            ADS_EXCLUDED_DOMAINS,
        )
        outputs["Privacy-Trackers.yaml"] = privacy
        write_domain_text(generated / "Privacy-Trackers.domains.txt", privacy)
    if category in ("all", "protection"):
        protection_doc = build_protection_lists_doc()
        outputs["HTTPDNS-Reject.yaml"] = [
            *[Rule("DOMAIN-SUFFIX", d) for d in protection_doc["httpdns"]["domains"]],
            *[Rule("IP-CIDR", c, "no-resolve") for c in protection_doc["httpdns"]["ipv4_cidrs"]],
        ]
        outputs["PCDN-Reject.yaml"] = [Rule("DOMAIN-SUFFIX", d) for d in protection_doc["pcdn"]["domains"]]
        write_protection_lists_json(generated / "Protection-Lists.json", protection_doc)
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
        outputs["Microsoft-AI.yaml"] = microsoft_bing_rules()
    if category in ("all", "microsoft"):
        outputs["Microsoft-AI.yaml"] = microsoft_bing_rules()
        outputs["Microsoft-Direct.yaml"] = microsoft_direct_rules(sources["microsoft"], sources["onedrive"])
    if category in ("all", "media"):
        outputs["Foreign-Media.yaml"] = dedupe(
            merge(sources, ["telegram", "proxy_media", "netflix", "youtube", "bahamut"]) + FOREIGN_MEDIA_SUPPLEMENTAL
        )
        outputs["Domestic-Media.yaml"] = merge(sources, ["bilibili_hmt", "bilibili", "china_media", "netease_music"])
    for filename, rules in outputs.items():
        write_classical(generated / filename, rules, f"Generated by openclash-rule-library: {filename}")
    return {filename: len(dedupe(rules)) for filename, rules in outputs.items()}
