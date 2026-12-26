import tempfile
import unittest
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from rules import (
    ADS_EXCLUDED_DOMAINS,
    FOREIGN_MEDIA_SUPPLEMENTAL,
    MICROSOFT_BING_POLLUTED,
    PRIVACY_PCDN_RULES,
    Rule,
    apple_ai_rules,
    apple_direct_rules,
    apple_proxy_rules,
    dedupe,
    google_domain_rules,
    google_ip_rules,
    merged_ai_rules,
    microsoft_bing_rules,
    microsoft_direct_rules,
    parse_rules,
    subtract,
)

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
DOMAIN-SUFFIX,smoot.apple.com
""")
        proxy = apple_proxy_rules()
        direct = apple_direct_rules(upstream, siri)
        self.assertIn(Rule("DOMAIN-KEYWORD", "-buy.itunes.apple.com"), proxy)
        self.assertIn(Rule("DOMAIN", "auth.itunes.apple.com"), proxy)
        self.assertIn(Rule("DOMAIN", "gsp64-ssl.ls.apple.com"), proxy)
        self.assertIn(Rule("DOMAIN-SUFFIX", "ls.apple.com"), proxy)
        self.assertIn(Rule("DOMAIN", "configuration.apple.com"), proxy)
        self.assertIn(Rule("DOMAIN", "gateway.icloud.com"), proxy)
        self.assertIn(Rule("DOMAIN", "news-edge.apple.com"), proxy)
        self.assertIn(Rule("DOMAIN", "news-events.apple.com"), proxy)
        self.assertIn(Rule("DOMAIN", "news-sports-events.apple.com"), proxy)
        self.assertIn(Rule("DOMAIN-SUFFIX", "smoot.apple.com"), proxy)
        self.assertNotIn(Rule("DOMAIN-SUFFIX", "itunes.apple.com"), proxy)
        self.assertIn(Rule("DOMAIN-SUFFIX", "siri.apple.com"), direct)
        self.assertIn(Rule("DOMAIN", "dejavu.apple.com"), direct)
        self.assertIn(Rule("DOMAIN-SUFFIX", "cdn-apple.com"), direct)
        self.assertNotIn(Rule("DOMAIN-SUFFIX", "akadns.net"), direct)
        self.assertNotIn(Rule("DOMAIN-SUFFIX", "crashlytics.com"), direct)
        self.assertNotIn(Rule("DOMAIN-SUFFIX", "appstore.com"), direct)
        self.assertNotIn(Rule("DOMAIN-SUFFIX", "apple.news"), direct)
        self.assertNotIn(Rule("DOMAIN-SUFFIX", "smoot.apple.com"), direct)
        self.assertIn("news-events.apple.com", ADS_EXCLUDED_DOMAINS)
        self.assertIn("news-sports-events.apple.com", ADS_EXCLUDED_DOMAINS)
        self.assertNotIn("iadsdk.apple.com", ADS_EXCLUDED_DOMAINS)

    def test_privacy_pcdn_rules_are_curated_domain_suffixes(self):
        self.assertGreaterEqual(len(PRIVACY_PCDN_RULES), 27)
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
            "stun.play.aiseet.atianqi.com",
            "punch-p2p.play.aiseet.atianqi.com",
            "signal.api.mgtv.com",
            "signal2.api.mgtv.com",
        ):
            self.assertIn(required, values)

    def test_ads_tv_whitelist_and_ott_supplemental(self):
        from rules import ADS_EXCLUDED_DOMAINS, ADS_SUPPLEMENTAL, PRIVACY_TV_TELEMETRY_RULES, filter_excluded_domains

        supp = {rule.value for rule in ADS_SUPPLEMENTAL}
        for required_ad in (
            "httpdns.bz.mgtv.com",
            "hasten.qilindianji.com",
            "lives.l.aiseet.atianqi.com",
            "livep.l.aiseet.atianqi.com",
            "xsgdt.play.aiseet.atianqi.com",
            "rpt-gdt.play.aiseet.atianqi.com",
            "p-l.play.aiseet.atianqi.com",
            "news-l.play.aiseet.atianqi.com",
            "vgdt.gtimg.cn",
            "t.in-neo.cn",
        ):
            self.assertIn(required_ad, supp)

        telem = {rule.value for rule in PRIVACY_TV_TELEMETRY_RULES}
        self.assertEqual(len(PRIVACY_TV_TELEMETRY_RULES), len(telem))
        for required_telem in (
            "sdk-e.play.aiseet.atianqi.com",
            "htrace.play.aiseet.atianqi.com",
            "dp3.play.aiseet.atianqi.com",
            "new-otheve.play.aiseet.atianqi.com",
            "new-othstr.play.aiseet.atianqi.com",
            "creport-start.play.aiseet.atianqi.com",
        ):
            self.assertIn(required_telem, telem)

        # None of the supplemental ad/PCDN/telemetry rules may match protected OTT playback/business domains
        protected_business = (
            "policy.video.ptqy.gitv.tv",
            "static-s.iqiyi.com",
            "cache.video.ptqy.gitv.tv",
            "data.video.ptqy.gitv.tv",
            "inott.bz.mgtv.com",
            "ott.bz.mgtv.com",
            "tv.aiseet.atianqi.com",
            "vv.play.aiseet.atianqi.com",
            "ltsyd.qq.com",
            "tivimate.b4a.io",
            "dl-tclapp.appstorehuan.com",
        )
        all_custom = ADS_SUPPLEMENTAL + PRIVACY_PCDN_RULES + PRIVACY_TV_TELEMETRY_RULES
        for host in protected_business:
            for rule in all_custom:
                self.assertFalse(
                    host == rule.value or host.endswith("." + rule.value),
                    f"custom rule {rule.value} must not match protected host {host}",
                )

        sample = [
            Rule("DOMAIN-SUFFIX", "policy.video.ptqy.gitv.tv"),
            Rule("DOMAIN", "static-s.iqiyi.com"),
            Rule("DOMAIN-SUFFIX", "da.mgtv.com"),
        ]
        kept = filter_excluded_domains(sample, ADS_EXCLUDED_DOMAINS)
        self.assertEqual(kept, [Rule("DOMAIN-SUFFIX", "da.mgtv.com")])

    def test_validate_outputs_rejects_parent_suffix_and_prefix_mismatch(self):
        from validate_outputs import check_ruleset_outputs

        req = [Rule("DOMAIN-SUFFIX", "vgdt.gtimg.cn")]
        excl = {"static-s.iqiyi.com", "policy.video.ptqy.gitv.tv"}
        ok_yaml = "# Generated\npayload:\n  - DOMAIN-SUFFIX,vgdt.gtimg.cn\n"
        ok_dom = "+.vgdt.gtimg.cn\n"
        check_ruleset_outputs("Ads-Reject", ok_yaml, ok_dom, req, excl)

        # Parent suffix in YAML covering excluded domain must fail
        with self.assertRaises(SystemExit):
            check_ruleset_outputs("Ads-Reject", ok_yaml + "  - DOMAIN-SUFFIX,iqiyi.com\n", ok_dom, req, excl)
        # Parent suffix in domains.txt covering excluded domain must fail
        with self.assertRaises(SystemExit):
            check_ruleset_outputs("Ads-Reject", ok_yaml, ok_dom + "+.iqiyi.com\n", req, excl)
        # Prefix-colliding longer domain in YAML must not satisfy exact required rule
        bad_prefix_yaml = "# Generated\npayload:\n  - DOMAIN-SUFFIX,vgdt.gtimg.cn.invalid\n"
        with self.assertRaises(SystemExit):
            check_ruleset_outputs("Ads-Reject", bad_prefix_yaml, ok_dom, req, excl)

    def test_protection_category_generates_httpdns_pcdn_and_json(self):
        from rules import HTTPDNS_DOMAINS, HTTPDNS_IPV4_CIDRS, build_protection_lists_doc, generate

        doc = build_protection_lists_doc()
        self.assertEqual(doc["version"], 1)
        self.assertEqual(set(doc["httpdns"]["domains"]), set(HTTPDNS_DOMAINS))
        self.assertEqual(set(doc["httpdns"]["ipv4_cidrs"]), set(HTTPDNS_IPV4_CIDRS))
        self.assertIn("101.42.123.128/32", doc["httpdns"]["ipv4_cidrs"])
        self.assertIn("101.42.126.197/32", doc["httpdns"]["ipv4_cidrs"])
        self.assertIn("stun.play.aiseet.atianqi.com", doc["pcdn"]["domains"])
        self.assertIn("signal.api.mgtv.com", doc["pcdn"]["domains"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sources.json").write_text("{}\n")
            counts = generate(root, offline=True, category="protection")
            self.assertEqual(counts["HTTPDNS-Reject.yaml"], len(HTTPDNS_DOMAINS) + len(HTTPDNS_IPV4_CIDRS))
            self.assertEqual(counts["PCDN-Reject.yaml"], len(PRIVACY_PCDN_RULES))
            parsed_json = json.loads((root / "generated" / "Protection-Lists.json").read_text())
            self.assertEqual(parsed_json, doc)
            httpdns_text = (root / "generated" / "HTTPDNS-Reject.yaml").read_text()
            self.assertIn("  - IP-CIDR,101.42.123.128/32,no-resolve\n", httpdns_text)
            self.assertIn("  - DOMAIN-SUFFIX,httpdns.bz.mgtv.com\n", httpdns_text)
            pcdn_text = (root / "generated" / "PCDN-Reject.yaml").read_text()
            self.assertIn("  - DOMAIN-SUFFIX,stun.play.aiseet.atianqi.com\n", pcdn_text)

    def test_protection_validation_rejects_overlapping_nonpublic_cidrs_and_bad_docs(self):
        from rules import validate_protection_lists_doc

        # Valid: httpdns with domains and empty ipv4_cidrs=[]
        ok = validate_protection_lists_doc({"version": 1, "httpdns": {"domains": ["httpdns.bz.mgtv.com"], "ipv4_cidrs": []}})
        self.assertEqual(ok["httpdns"]["ipv4_cidrs"], [])

        bad_docs = [
            {"httpdns": {"domains": ["a.example"], "ipv4_cidrs": []}},
            {"version": 1.0, "httpdns": {"domains": ["a.example"], "ipv4_cidrs": []}},
            {"version": True, "httpdns": {"domains": ["a.example"], "ipv4_cidrs": []}},
            {"version": 2, "httpdns": {"domains": ["a.example"], "ipv4_cidrs": []}},
            {"version": 1, "unknown": 1, "httpdns": {"domains": ["a.example"], "ipv4_cidrs": []}},
            {"version": 1, "httpdns": {}},
            {"version": 1, "httpdns": None},
            {"version": 1, "httpdns": {"domains": None, "ipv4_cidrs": []}},
            {"version": 1, "pcdn": {"domains": []}},
            {"version": 1, "pcdn": {"domains": None}},
            {"version": 1, "httpdns": {"domains": ["bad,REJECT"], "ipv4_cidrs": []}},
            {"version": 1, "httpdns": {"domains": [], "ipv4_cidrs": ["8.8.8.8"]}},
            {"version": 1, "httpdns": {"domains": [], "ipv4_cidrs": ["8.8.8.0/255.255.255.0"]}},
            {"version": 1, "httpdns": {"domains": [], "ipv4_cidrs": ["8.8.8.0/024"]}},
            {"version": 1, "httpdns": {"domains": [], "ipv4_cidrs": ["08.8.8.0/24"]}},
            {"version": 1, "httpdns": {"domains": [], "ipv4_cidrs": ["224.0.0.0/8"]}},
            {"version": 1, "httpdns": {"domains": [], "ipv4_cidrs": ["100.0.0.0/8"]}},
            {"version": 1, "httpdns": {"domains": [], "ipv4_cidrs": ["192.0.0.0/8"]}},
            {"version": 1, "httpdns": {"domains": [], "ipv4_cidrs": ["101.42.123.128/24"]}},
            {"version": 1, "pcdn": {"domains": [f"d{i}.example.com" for i in range(2049)]}},
        ]
        for bad in bad_docs:
            with self.assertRaises(ValueError, msg=f"must reject {bad!r}"):
                validate_protection_lists_doc(bad)

    def test_microsoft_split_and_foreign_media_supplemental(self):
        ms = parse_rules("""DOMAIN-KEYWORD,microsoft
DOMAIN-SUFFIX,aka.ms
DOMAIN-SUFFIX,bing.com
DOMAIN-SUFFIX,outlook.com
DOMAIN-SUFFIX,windowsupdate.com
""")
        od = parse_rules("""DOMAIN-KEYWORD,onedrive
DOMAIN-SUFFIX,onedrive.com
DOMAIN-SUFFIX,onedrive.live.com
DOMAIN-SUFFIX,sharepoint.com
""")
        bing = microsoft_bing_rules()
        direct = microsoft_direct_rules(ms, od)
        for polluted in MICROSOFT_BING_POLLUTED:
            self.assertIn(polluted, bing)
            self.assertNotIn(polluted, direct)
        self.assertIn(Rule("DOMAIN-SUFFIX", "login.microsoftonline.com"), bing)
        self.assertIn(Rule("DOMAIN-SUFFIX", "aka.ms"), bing)
        self.assertIn(Rule("DOMAIN-SUFFIX", "onedrive.live.com"), bing)
        self.assertNotIn(Rule("DOMAIN-SUFFIX", "bing.com"), direct)
        self.assertIn(Rule("DOMAIN-SUFFIX", "onedrive.com"), direct)
        self.assertIn(Rule("DOMAIN-SUFFIX", "outlook.com"), direct)
        self.assertIn(Rule("DOMAIN-SUFFIX", "windowsupdate.com"), direct)
        self.assertIn(Rule("DOMAIN-KEYWORD", "microsoft"), direct)

        fm_values = {rule.value for rule in FOREIGN_MEDIA_SUPPLEMENTAL}
        for required in (
            "steamcommunity.com",
            "store.steampowered.com",
            "api.steampowered.com",
            "shared.fastly.steamstatic.com",
            "epicgames.dev",
            "nintendo.com.au",
            "ttmeiju.com",
            "sinaapp.com",
        ):
            self.assertIn(required, fm_values)


if __name__ == "__main__":
    unittest.main()
