import tempfile
import unittest
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from rules import Rule, dedupe, google_domain_rules, google_ip_rules, merged_ai_rules, parse_rules, subtract

class RuleTests(unittest.TestCase):
    def test_parse_and_dedupe_preserve_semantics(self):
        rules = parse_rules("""payload:\n  - DOMAIN,Example.COM\n  - DOMAIN-SUFFIX,example.com\n  - DOMAIN-SUFFIX,example.com\n  - DOMAIN-KEYWORD,example\n  - IP-CIDR,17.0.0.0/8,no-resolve\n""")
        self.assertEqual(len(dedupe(rules)), 4)
        self.assertIn(Rule("DOMAIN-KEYWORD", "example"), dedupe(rules))
        self.assertIn(Rule("IP-CIDR", "17.0.0.0/8", "no-resolve"), dedupe(rules))

    def test_privacy_overlap_belongs_to_ads(self):
        ads = [Rule("DOMAIN", "ads.example")]
        privacy = [Rule("DOMAIN", "ads.example"), Rule("DOMAIN", "tracker.example")]
        self.assertEqual(subtract(privacy, ads), [Rule("DOMAIN", "tracker.example")])

    def test_google_domain_semantics_and_ai_partition(self):
        google = google_domain_rules("# upstream\n+.google.com\nExact.Example\n")
        self.assertEqual(google, [Rule("DOMAIN", "exact.example"), Rule("DOMAIN-SUFFIX", "google.com")])
        ai = parse_rules("""DOMAIN,gemini.google.com
DOMAIN-SUFFIX,copilot.microsoft.com
DOMAIN,api.githubcopilot.com
DOMAIN-KEYWORD,antigravity
IP-CIDR,34.8.0.0/16,no-resolve
DOMAIN-SUFFIX,openaiapi-site.azureedge.net
DOMAIN-SUFFIX,chatgpt.com
""")
        appleflow = parse_rules("DOMAIN,mask.icloud.com\nDOMAIN-SUFFIX,chatgpt.com\nDOMAIN-SUFFIX,exact.example\n")
        self.assertEqual(merged_ai_rules(ai, appleflow, google), parse_rules("""DOMAIN,mask.icloud.com
DOMAIN-SUFFIX,chatgpt.com
DOMAIN-SUFFIX,exact.example
DOMAIN-SUFFIX,openaiapi-site.azureedge.net
"""))

    def test_google_ips_exclude_cloud_for_both_families(self):
        google = json.dumps({"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}, {"ipv6Prefix": "2001:db8::/32"}]})
        cloud = json.dumps({"prefixes": [{"ipv4Prefix": "192.0.2.0/25"}, {"ipv6Prefix": "2001:db8::/33"}]})
        rules = google_ip_rules(google, cloud)
        self.assertEqual(rules, [Rule("IP-CIDR", "192.0.2.128/25", "no-resolve"), Rule("IP-CIDR6", "2001:db8:8000::/33", "no-resolve")])

if __name__ == "__main__":
    unittest.main()
