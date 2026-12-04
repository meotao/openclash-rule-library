from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
expected = {
    "AppleFlow-Siri-Direct.yaml": 1,
    "AppleFlow-AI-Proxy.yaml": 1,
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
filter_text = (root / "generated" / "fake-ip-filter.yaml").read_text()
for value in ("guzzoni.apple.com", "+.siri.apple.com", "gspe1-ssl.ls.apple.com"):
    if value not in filter_text:
        raise SystemExit(f"missing Fake-IP exclusion: {value}")
print("generated outputs valid")
