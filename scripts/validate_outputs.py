from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
expected = {
    "AppleFlow-Siri-Direct.yaml": 1,
    "AppleFlow-AI-Proxy.yaml": 1,
    "Apple-Proxy.yaml": 1,
    "Apple-Direct.yaml": 1,
    "Ads-Reject.yaml": 1,
    "Privacy-Trackers.yaml": 1,
    "AI-All.yaml": 1,
    "AI-Merged.yaml": 1,
    "Google-Domains.yaml": 1,
    "Google-IPs.yaml": 1,
    "Microsoft-AI.yaml": 1,
    "Foreign-Media.yaml": 1,
    "Domestic-Media.yaml": 1,
}
for name in expected:
    path = root / "generated" / name
    text = path.read_text()
    if not text.startswith("# Generated") or "payload:\n" not in text:
        raise SystemExit(f"invalid generated rule file: {name}")
    if text.count("\n  - ") == 0:
        raise SystemExit(f"empty generated rule file: {name}")
for name in ("AppleFlow-AI-Proxy.yaml", "AI-Merged.yaml"):
    text = (root / "generated" / name).read_text()
    for forbidden in ("mask.icloud.com", "mask-h2.icloud.com", "mask-api.icloud.com"):
        if forbidden in text:
            raise SystemExit(f"unexpected Private Relay entry {forbidden} in {name}")
apple_direct = (root / "generated" / "Apple-Direct.yaml").read_text()
for required in ("DOMAIN-SUFFIX,siri.apple.com", "DOMAIN-SUFFIX,guzzoni.apple.com", "DOMAIN-SUFFIX,cdn-apple.com"):
    if required not in apple_direct:
        raise SystemExit(f"missing required Apple-Direct entry {required}")
for forbidden in ("DOMAIN-SUFFIX,akadns.net", "DOMAIN-SUFFIX,crashlytics.com"):
    if forbidden in apple_direct:
        raise SystemExit(f"unexpected non-Apple entry {forbidden} in Apple-Direct.yaml")
apple_proxy = (root / "generated" / "Apple-Proxy.yaml").read_text()
for required in ("DOMAIN-KEYWORD,-buy.itunes.apple.com", "DOMAIN,auth.itunes.apple.com", "DOMAIN,gsp64-ssl.ls.apple.com"):
    if required not in apple_proxy:
        raise SystemExit(f"missing required Apple-Proxy entry {required}")
if "DOMAIN-SUFFIX,itunes.apple.com" in apple_proxy:
    raise SystemExit("Apple-Proxy.yaml must not match bulk download hosts under itunes.apple.com")
filter_text = (root / "generated" / "fake-ip-filter.yaml").read_text()
for value in ("guzzoni.apple.com", "+.siri.apple.com", "gspe1-ssl.ls.apple.com"):
    if value not in filter_text:
        raise SystemExit(f"missing Fake-IP exclusion: {value}")
for forbidden in ("mask.icloud.com", "mask-h2.icloud.com", "mask-api.icloud.com"):
    if forbidden in filter_text:
        raise SystemExit(f"unexpected Private Relay Fake-IP exclusion: {forbidden}")
privacy_yaml = (root / "generated" / "Privacy-Trackers.yaml").read_text()
privacy_domains = (root / "generated" / "Privacy-Trackers.domains.txt").read_text()
for required in (
    "apd-pcdnwxstat.teg.tencent-cloud.net",
    "puncher-ipv6.dcdn.baidu.com",
    "mcdn.bilivideo.cn",
    "xycdn.com",
    "onethingpcs.com",
):
    if f"DOMAIN-SUFFIX,{required}" not in privacy_yaml:
        raise SystemExit(f"missing required PCDN entry in Privacy-Trackers.yaml: {required}")
    if f"+.{required}" not in privacy_domains:
        raise SystemExit(f"missing required PCDN entry in Privacy-Trackers.domains.txt: {required}")
print("generated outputs valid")
