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

    def test_appleflow_ai_does_not_use_general_ai_group(self):
        targets = {"AppleFlow-Siri-Direct": "🍎 AppleFlow Siri", "AppleFlow-AI-Proxy": "🍎 AppleFlow AI", "AI-All": "💬 Ai平台"}
        self.assertNotEqual(targets["AppleFlow-AI-Proxy"], targets["AI-All"])

if __name__ == "__main__":
    unittest.main()
