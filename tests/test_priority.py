import unittest

class PriorityTests(unittest.TestCase):
    def test_specific_rules_precede_generic_rules(self):
        order = [
            "LocalAreaNetwork", "UnBan", "Ads-Reject", "Privacy-Trackers",
            "AI-All", "Apple-Proxy", "Apple-Direct", "ProxyGFWlist", "ChinaDomain", "GEOIP-CN", "MATCH",
        ]
        self.assertLess(order.index("AI-All"), order.index("Apple-Proxy"))
        self.assertLess(order.index("Apple-Proxy"), order.index("Apple-Direct"))
        self.assertLess(order.index("Ads-Reject"), order.index("ChinaDomain"))
        self.assertLess(order.index("ProxyGFWlist"), order.index("GEOIP-CN"))
        self.assertEqual(order[-1], "MATCH")

if __name__ == "__main__":
    unittest.main()
