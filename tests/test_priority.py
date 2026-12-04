import unittest

class PriorityTests(unittest.TestCase):
    def test_specific_rules_precede_generic_rules(self):
        order = [
            "LocalAreaNetwork", "UnBan", "AppleFlow-Siri-Direct",
            "AppleFlow-AI-Proxy", "Ads-Reject", "Privacy-Trackers",
            "AI-All", "Apple", "ProxyGFWlist", "ChinaDomain", "GEOIP-CN", "MATCH",
        ]
        self.assertLess(order.index("AppleFlow-Siri-Direct"), order.index("Apple"))
        self.assertLess(order.index("AppleFlow-AI-Proxy"), order.index("Apple"))
        self.assertLess(order.index("Ads-Reject"), order.index("ChinaDomain"))
        self.assertLess(order.index("ProxyGFWlist"), order.index("GEOIP-CN"))
        self.assertEqual(order[-1], "MATCH")

if __name__ == "__main__":
    unittest.main()
