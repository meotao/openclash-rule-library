import tempfile
import unittest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from rules import Rule, dedupe, parse_rules, subtract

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

if __name__ == "__main__":
    unittest.main()
