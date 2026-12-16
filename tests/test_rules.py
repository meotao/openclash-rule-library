import tempfile
import unittest
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from rules import PRIVACY_PCDN_RULES, Rule, apple_ai_rules, apple_direct_rules, apple_proxy_rules, dedupe, google_domain_rules, google_ip_rules, merged_ai_rules, parse_rules, subtract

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
        appleflow = parse_rules("DOMAIN,mask.icloud.com\nDOMAIN,mask-api.icloud.com\nDOMAIN,gspe1-ssl.ls.apple.com\nDOMAIN-SUFFIX,chatgpt.com\nDOMAIN-SUFFIX,exact.example\n")
        self.assertEqual(merged_ai_rules(ai, appleflow, google), parse_rules("""DOMAIN,gspe1-ssl.ls.apple.com
DOMAIN-SUFFIX,chatgpt.com
DOMAIN-SUFFIX,exact.example
DOMAIN-SUFFIX,openaiapi-site.azureedge.net
"""))
        self.assertEqual(apple_ai_rules(appleflow), parse_rules("""DOMAIN,gspe1-ssl.ls.apple.com
DOMAIN-SUFFIX,chatgpt.com
DOMAIN-SUFFIX,exact.example
"""))

    def test_google_ips_exclude_cloud_for_both_families(self):
        google = json.dumps({"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}, {"ipv6Prefix": "2001:db8::/32"}]})
        cloud = json.dumps({"prefixes": [{"ipv4Prefix": "192.0.2.0/25"}, {"ipv6Prefix": "2001:db8::/33"}]})
        rules = google_ip_rules(google, cloud)
        self.assertEqual(rules, [Rule("IP-CIDR", "192.0.2.128/25", "no-resolve"), Rule("IP-CIDR6", "2001:db8:8000::/33", "no-resolve")])

    def test_apple_split_merges_siri_into_direct_and_excludes_non_apple_and_proxy_items(self):
        upstream = parse_rules("""DOMAIN-SUFFIX,apple.com
DOMAIN-SUFFIX,cdn-apple.com
DOMAIN-SUFFIX,akadns.net
DOMAIN-SUFFIX,crashlytics.com
DOMAIN-SUFFIX,appstore.com
DOMAIN-SUFFIX,apple.news
IP-CIDR,17.0.0.0/8,no-resolve
""")
        siri = parse_rules("""DOMAIN,dejavu.apple.com
DOMAIN-SUFFIX,siri.apple.com
DOMAIN-SUFFIX,guzzoni.apple.com
""")
        proxy = apple_proxy_rules()
        direct = apple_direct_rules(upstream, siri)
        self.assertIn(Rule("DOMAIN-KEYWORD", "-buy.itunes.apple.com"), proxy)
        self.assertIn(Rule("DOMAIN", "auth.itunes.apple.com"), proxy)
        self.assertIn(Rule("DOMAIN", "gsp64-ssl.ls.apple.com"), proxy)
        self.assertNotIn(Rule("DOMAIN-SUFFIX", "itunes.apple.com"), proxy)
        self.assertIn(Rule("DOMAIN-SUFFIX", "siri.apple.com"), direct)
        self.assertIn(Rule("DOMAIN", "dejavu.apple.com"), direct)
        self.assertIn(Rule("DOMAIN-SUFFIX", "cdn-apple.com"), direct)
        self.assertNotIn(Rule("DOMAIN-SUFFIX", "akadns.net"), direct)
        self.assertNotIn(Rule("DOMAIN-SUFFIX", "crashlytics.com"), direct)
        self.assertNotIn(Rule("DOMAIN-SUFFIX", "appstore.com"), direct)
        self.assertNotIn(Rule("DOMAIN-SUFFIX", "apple.news"), direct)

    def test_privacy_pcdn_rules_are_curated_domain_suffixes(self):
        self.assertGreaterEqual(len(PRIVACY_PCDN_RULES), 20)
        self.assertEqual(len(PRIVACY_PCDN_RULES), len(set(PRIVACY_PCDN_RULES)))
        for rule in PRIVACY_PCDN_RULES:
            self.assertEqual(rule.kind, "DOMAIN-SUFFIX")
            self.assertTrue(rule.value and "." in rule.value)
        values = {rule.value for rule in PRIVACY_PCDN_RULES}
        for required in (
            "apd-pcdnwxstat.teg.tencent-cloud.net",
            "puncher-ipv6.dcdn.baidu.com",
            "mcdn.bilivideo.cn",
            "xycdn.com",
            "onethingpcs.com",
        ):
            self.assertIn(required, values)

    def test_ads_tv_whitelist_and_httpdns_supplemental(self):
        from scripts.rules import ADS_EXCLUDED_DOMAINS, ADS_SUPPLEMENTAL, Rule, filter_excluded_domains

        supp = {rule.value for rule in ADS_SUPPLEMENTAL}
        self.assertIn("httpdns.bz.mgtv.com", supp)
        self.assertIn("hasten.qilindianji.com", supp)
        sample = [
            Rule("DOMAIN-SUFFIX", "policy.video.ptqy.gitv.tv"),
            Rule("DOMAIN", "static-s.iqiyi.com"),
            Rule("DOMAIN-SUFFIX", "da.mgtv.com"),
        ]
        kept = filter_excluded_domains(sample, ADS_EXCLUDED_DOMAINS)
        self.assertEqual(kept, [Rule("DOMAIN-SUFFIX", "da.mgtv.com")])


if __name__ == "__main__":
    unittest.main()
