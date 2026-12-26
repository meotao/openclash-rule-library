import json
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "scripts"))
from rules import (
    ADS_EXCLUDED_DOMAINS,
    ADS_SUPPLEMENTAL,
    FOREIGN_MEDIA_SUPPLEMENTAL,
    HTTPDNS_RULES,
    MICROSOFT_BING_POLLUTED,
    PRIVACY_PCDN_RULES,
    PRIVACY_TV_TELEMETRY_RULES,
    build_protection_lists_doc,
    parse_rules,
)


def check_ruleset_outputs(
    label: str,
    yaml_text: str,
    domains_text: str,
    required_rules,
    excluded_domains: set[str],
) -> None:
    yaml_lines = {line.strip() for line in yaml_text.splitlines()}
    yaml_rules = set(parse_rules(yaml_text))
    domain_lines = {line.strip().lower() for line in domains_text.splitlines() if line.strip() and not line.strip().startswith("#")}
    excluded = {d.lower() for d in excluded_domains}

    for rule in required_rules:
        if rule not in yaml_rules or f"- {rule.line()}" not in yaml_lines:
            raise SystemExit(f"missing required entry in {label}.yaml: {rule.line()}")
        expected_domain = f"+.{rule.value}" if rule.kind == "DOMAIN-SUFFIX" else rule.value
        if expected_domain not in domain_lines:
            raise SystemExit(f"missing required entry in {label}.domains.txt: {expected_domain}")

    for rule in yaml_rules:
        if rule.kind == "DOMAIN" and rule.value in excluded:
            raise SystemExit(f"forbidden whitelisted domain in {label}.yaml: {rule.line()}")
        if rule.kind == "DOMAIN-SUFFIX" and any(
            target == rule.value or target.endswith("." + rule.value) for target in excluded
        ):
            raise SystemExit(f"forbidden parent/whitelisted suffix in {label}.yaml: {rule.line()}")

    for entry in domain_lines:
        if entry.startswith("+."):
            suffix = entry[2:]
            if any(target == suffix or target.endswith("." + suffix) for target in excluded):
                raise SystemExit(f"forbidden parent/whitelisted suffix in {label}.domains.txt: {entry}")
        elif entry in excluded:
            raise SystemExit(f"forbidden whitelisted domain in {label}.domains.txt: {entry}")


def validate_generated_outputs(repo_root: Path = root) -> None:
    expected = {
        "AppleFlow-Siri-Direct.yaml": 1,
        "AppleFlow-AI-Proxy.yaml": 1,
        "Apple-Proxy.yaml": 1,
        "Apple-Direct.yaml": 1,
        "Ads-Reject.yaml": 1,
        "Privacy-Trackers.yaml": 1,
        "HTTPDNS-Reject.yaml": 1,
        "PCDN-Reject.yaml": 1,
        "AI-All.yaml": 1,
        "AI-Merged.yaml": 1,
        "Google-Domains.yaml": 1,
        "Google-IPs.yaml": 1,
        "Microsoft-AI.yaml": 1,
        "Microsoft-Direct.yaml": 1,
        "Foreign-Media.yaml": 1,
        "Domestic-Media.yaml": 1,
    }
    for name in expected:
        path = repo_root / "generated" / name
        text = path.read_text()
        if not text.startswith("# Generated") or "payload:\n" not in text:
            raise SystemExit(f"invalid generated rule file: {name}")
        if text.count("\n  - ") == 0:
            raise SystemExit(f"empty generated rule file: {name}")
    for name in ("AppleFlow-AI-Proxy.yaml", "AI-Merged.yaml"):
        text = (repo_root / "generated" / name).read_text()
        for forbidden in ("mask.icloud.com", "mask-h2.icloud.com", "mask-api.icloud.com"):
            if forbidden in text:
                raise SystemExit(f"unexpected Private Relay entry {forbidden} in {name}")
    apple_direct = (repo_root / "generated" / "Apple-Direct.yaml").read_text()
    for required in ("DOMAIN-SUFFIX,siri.apple.com", "DOMAIN-SUFFIX,guzzoni.apple.com", "DOMAIN-SUFFIX,cdn-apple.com"):
        if required not in apple_direct:
            raise SystemExit(f"missing required Apple-Direct entry {required}")
    for forbidden in ("DOMAIN-SUFFIX,akadns.net", "DOMAIN-SUFFIX,crashlytics.com", "DOMAIN-SUFFIX,smoot.apple.com"):
        if forbidden in apple_direct:
            raise SystemExit(f"unexpected entry {forbidden} in Apple-Direct.yaml")
    apple_proxy = (repo_root / "generated" / "Apple-Proxy.yaml").read_text()
    for required in (
        "DOMAIN-KEYWORD,-buy.itunes.apple.com",
        "DOMAIN,auth.itunes.apple.com",
        "DOMAIN,gsp64-ssl.ls.apple.com",
        "DOMAIN-SUFFIX,ls.apple.com",
        "DOMAIN,configuration.apple.com",
        "DOMAIN,gateway.icloud.com",
        "DOMAIN,news-edge.apple.com",
        "DOMAIN,news-events.apple.com",
        "DOMAIN,news-sports-events.apple.com",
        "DOMAIN-SUFFIX,smoot.apple.com",
    ):
        if required not in apple_proxy:
            raise SystemExit(f"missing required Apple-Proxy entry {required}")
    if "DOMAIN-SUFFIX,itunes.apple.com" in apple_proxy:
        raise SystemExit("Apple-Proxy.yaml must not match bulk download hosts under itunes.apple.com")
    filter_text = (repo_root / "generated" / "fake-ip-filter.yaml").read_text()
    for value in ("guzzoni.apple.com", "+.siri.apple.com", "gspe1-ssl.ls.apple.com"):
        if value not in filter_text:
            raise SystemExit(f"missing Fake-IP exclusion: {value}")
    for forbidden in ("mask.icloud.com", "mask-h2.icloud.com", "mask-api.icloud.com", "+.smoot.apple.com"):
        if forbidden in filter_text:
            raise SystemExit(f"unexpected Fake-IP exclusion {forbidden} in fake-ip-filter.yaml")

    check_ruleset_outputs(
        "Ads-Reject",
        (repo_root / "generated" / "Ads-Reject.yaml").read_text(),
        (repo_root / "generated" / "Ads-Reject.domains.txt").read_text(),
        ADS_SUPPLEMENTAL,
        ADS_EXCLUDED_DOMAINS,
    )
    check_ruleset_outputs(
        "Privacy-Trackers",
        (repo_root / "generated" / "Privacy-Trackers.yaml").read_text(),
        (repo_root / "generated" / "Privacy-Trackers.domains.txt").read_text(),
        PRIVACY_PCDN_RULES + PRIVACY_TV_TELEMETRY_RULES,
        ADS_EXCLUDED_DOMAINS,
    )

    expected_protection = build_protection_lists_doc()
    protection_json_path = repo_root / "generated" / "Protection-Lists.json"
    protection_doc = json.loads(protection_json_path.read_text())
    if protection_doc != expected_protection:
        raise SystemExit("generated Protection-Lists.json does not match canonical protection rules")

    httpdns_yaml_rules = set(parse_rules((repo_root / "generated" / "HTTPDNS-Reject.yaml").read_text()))
    if httpdns_yaml_rules != set(HTTPDNS_RULES):
        raise SystemExit("generated HTTPDNS-Reject.yaml does not match canonical HTTPDNS_RULES")

    pcdn_yaml_rules = set(parse_rules((repo_root / "generated" / "PCDN-Reject.yaml").read_text()))
    if pcdn_yaml_rules != set(PRIVACY_PCDN_RULES):
        raise SystemExit("generated PCDN-Reject.yaml does not match canonical PRIVACY_PCDN_RULES")

    ms_ai_rules = set(parse_rules((repo_root / "generated" / "Microsoft-AI.yaml").read_text()))
    for required in MICROSOFT_BING_POLLUTED:
        if required not in ms_ai_rules:
            raise SystemExit(f"missing polluted Microsoft/OneDrive entry in Microsoft-AI.yaml: {required.line()}")

    ms_direct_rules = set(parse_rules((repo_root / "generated" / "Microsoft-Direct.yaml").read_text()))
    for forbidden in MICROSOFT_BING_POLLUTED:
        if forbidden in ms_direct_rules:
            raise SystemExit(f"polluted Microsoft/OneDrive entry must not appear in Microsoft-Direct.yaml: {forbidden.line()}")
    for required_line in ("DOMAIN-SUFFIX,onedrive.com", "DOMAIN-SUFFIX,outlook.com", "DOMAIN-SUFFIX,windowsupdate.com"):
        if parse_rules(required_line)[0] not in ms_direct_rules:
            raise SystemExit(f"missing required Microsoft-Direct.yaml entry: {required_line}")

    foreign_media_rules = set(parse_rules((repo_root / "generated" / "Foreign-Media.yaml").read_text()))
    for required in FOREIGN_MEDIA_SUPPLEMENTAL:
        if required not in foreign_media_rules:
            raise SystemExit(f"missing polluted/blocked domain in Foreign-Media.yaml: {required.line()}")


if __name__ == "__main__":
    validate_generated_outputs(root)
    print("generated outputs valid")
