import unittest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from integrate_openclash import group_block, rule_block

class IntegrationTests(unittest.TestCase):
    def test_groups_include_confirmed_controls(self):
        text = group_block()
        self.assertIn('- name: 🍎 AppleFlow Siri', text)
        self.assertIn('  - DIRECT\n  - REJECT', text)
        self.assertIn('- name: 🍎 AppleFlow AI', text)
        self.assertIn('- name: 🌍 国外媒体', text)
        self.assertIn('- name: 🌏 国内媒体', text)

    def test_rule_order(self):
        rules = rule_block().splitlines()
        index = {line: i for i, line in enumerate(rules)}
        self.assertIn('- RULE-SET,WebRTCGuard,REJECT', index)
        self.assertLess(index['- RULE-SET,UnBan,🎯 全球直连'], index['- RULE-SET,WebRTCGuard,REJECT'])
        self.assertLess(index['- RULE-SET,AppleFlowSiri,🍎 AppleFlow Siri'], index['- RULE-SET,Apple,🍎 苹果服务'])
        self.assertLess(index['- RULE-SET,AppleFlowAI,🍎 AppleFlow AI'], index['- RULE-SET,Apple,🍎 苹果服务'])
        self.assertLess(index['- RULE-SET,AdsReject,🛑 广告拦截'], index['- RULE-SET,ChinaDomain,🎯 全球直连'])
        self.assertEqual(rules[-1], '- MATCH,🐟 漏网之鱼')

if __name__ == '__main__':
    unittest.main()
