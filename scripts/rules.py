from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import json
import re
import urllib.request

RULE_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6"}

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

def write_classical(path: Path, rules: list[Rule], header: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"# {header}", "payload:"]
    lines.extend(f"  - {rule.line()}" for rule in dedupe(rules))
    path.write_text("\n".join(lines) + "\n")

def fetch(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "openclash-rule-library/0.1"})
    return urllib.request.urlopen(request, timeout=30).read().decode("utf-8", "replace")

def load_manifest(root: Path) -> dict:
    return json.loads((root / "sources.json").read_text())

def load_sources(root: Path, offline: bool = False, names: set[str] | None = None) -> dict[str, list[Rule]]:
    manifest = load_manifest(root)
    sources: dict[str, list[Rule]] = {}
    for name, item in manifest.items():
        if names is not None and name not in names:
            continue
        fixture = root / "fixtures" / f"{name}.txt"
        text = fixture.read_text() if offline and fixture.exists() else fetch(item["url"])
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

def generate(root: Path, offline: bool = False, category: str = "all") -> dict[str, int]:
    groups = {
        "appleflow": {"appleflow_siri", "appleflow_pcc", "appleflow_ai_ext"},
        "ads": {"awavenue_ads", "easylist"},
        "privacy": {"easyprivacy", "awavenue_ads", "easylist"},
        "ai": {"ai", "openai"},
        "media": {"telegram", "proxy_media", "netflix", "youtube", "bahamut", "bilibili_hmt", "bilibili", "china_media", "netease_music"},
    }
    needed = None if category == "all" else groups[category]
    sources = load_sources(root, offline=offline, names=needed)
    generated = root / "generated"
    generated.mkdir(exist_ok=True)
    outputs: dict[str, list[Rule]] = {}
    if category in ("all", "appleflow"):
        siri = merge(sources, ["appleflow_siri"])
        pcc = merge(sources, ["appleflow_pcc"])
        outputs["AppleFlow-Siri-Direct.yaml"] = siri
        outputs["AppleFlow-AI-Proxy.yaml"] = merge(sources, ["appleflow_pcc", "appleflow_ai_ext"])
        fake_ip_domains = [rule for rule in siri + pcc if rule.kind in {"DOMAIN", "DOMAIN-SUFFIX"}]
        fake_ip_values = [rule.value if rule.kind == "DOMAIN" else "+." + rule.value for rule in dedupe(fake_ip_domains)]
        fake_ip_values.append("+.push.apple.com")
        (generated / "fake-ip-filter.yaml").write_text("# Generated AppleFlow Fake-IP exclusions\nfake-ip-filter:\n" + "".join(f"  - {value}\n" for value in sorted(set(fake_ip_values))))
    if category in ("all", "ads"):
        ads = merge(sources, ["awavenue_ads", "easylist"])
        outputs["Ads-Reject.yaml"] = ads
        avenue = [rule for rule in sources["awavenue_ads"] if rule.kind in {"DOMAIN", "DOMAIN-SUFFIX"}]
        (generated / "awavenue-cn-bypass.txt").write_text("\n".join(rule.line() for rule in avenue) + "\n")
    if category in ("all", "privacy"):
        ads = merge(sources, ["awavenue_ads", "easylist"])
        outputs["Privacy-Trackers.yaml"] = subtract(sources["easyprivacy"], ads)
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
        outputs["AI-All.yaml"] = merge(sources, ["ai", "openai"]) + supplemental_rules
    if category in ("all", "media"):
        outputs["Foreign-Media.yaml"] = merge(sources, ["telegram", "proxy_media", "netflix", "youtube", "bahamut"])
        outputs["Domestic-Media.yaml"] = merge(sources, ["bilibili_hmt", "bilibili", "china_media", "netease_music"])
    for filename, rules in outputs.items():
        write_classical(generated / filename, rules, f"Generated by openclash-rule-library: {filename}")
    return {filename: len(rules) for filename, rules in outputs.items()}
