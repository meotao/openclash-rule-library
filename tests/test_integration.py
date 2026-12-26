import unittest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from integrate_openclash import GENERATED_PROVIDERS, google_dns_policy, group_block, rule_block

class IntegrationTests(unittest.TestCase):
    def test_groups_include_confirmed_controls(self):
        text = group_block()
        self.assertIn('- name: 🍎 苹果分流', text)
        self.assertIn('- name: 🍎 苹果直连', text)
        self.assertNotIn('🍎 AppleFlow Siri', text)
        self.assertNotIn('🍎 苹果服务', text)
        self.assertIn('- name: 🌐 Google\n  type: select\n  proxies:\n  - ♻️ 自动选择\n  - 🚀 手动切换\n', text)
        self.assertNotIn('🍎 AppleFlow AI', text)
        self.assertNotIn('📢 谷歌FCM', text)
        self.assertIn('- name: 🌍 国外媒体', text)
        self.assertIn('- name: 🌏 国内媒体', text)
        self.assertIn('- name: Ⓜ️ 微软Bing', text)
        self.assertIn('- name: Ⓜ️ 微软直连', text)
        self.assertNotIn('Ⓜ️ 微软服务', text)
        self.assertNotIn('Ⓜ️ 微软云盘', text)

    def test_rule_order(self):
        rules = rule_block().splitlines()
        index = {line: i for i, line in enumerate(rules)}
        self.assertIn('- RULE-SET,WebRTCGuard,REJECT', index)
        self.assertLess(index['- RULE-SET,UnBan,🎯 全球直连'], index['- RULE-SET,WebRTCGuard,REJECT'])
        self.assertLess(index['- AND,((RULE-SET,UnBan),(RULE-SET,GoogleDomains)),🌐 Google'], index['- RULE-SET,UnBan,🎯 全球直连'])
        self.assertLess(index['- RULE-SET,PrivacyTrackers,🛡️ 隐私保护'], index['- RULE-SET,GoogleDomains,🌐 Google'])
        self.assertLess(index['- RULE-SET,GoogleDomains,🌐 Google'], index['- RULE-SET,AIAll,💬 Ai平台'])
        self.assertLess(index['- RULE-SET,MicrosoftAI,Ⓜ️ 微软Bing'], index['- RULE-SET,AIAll,💬 Ai平台'])
        self.assertLess(index['- RULE-SET,AIAll,💬 Ai平台'], index['- RULE-SET,MicrosoftDirect,Ⓜ️ 微软直连'])
        self.assertLess(index['- RULE-SET,Bing,Ⓜ️ 微软Bing'], index['- RULE-SET,MicrosoftDirect,Ⓜ️ 微软直连'])
        self.assertNotIn('- RULE-SET,OneDrive,Ⓜ️ 微软云盘', index)
        self.assertNotIn('- RULE-SET,Microsoft,Ⓜ️ 微软服务', index)
        self.assertLess(index['- RULE-SET,ForeignMedia,🌍 国外媒体'], index['- RULE-SET,Steam,🎮 游戏平台'])
        self.assertLess(index['- RULE-SET,ForeignMedia,🌍 国外媒体'], index['- RULE-SET,ChinaDomain,🎯 全球直连'])
        self.assertLess(index['- RULE-SET,SteamCN,🎯 全球直连'], index['- RULE-SET,ForeignMedia,🌍 国外媒体'])
        self.assertLess(index['- RULE-SET,AIAll,💬 Ai平台'], index['- RULE-SET,AppleProxy,🍎 苹果分流'])
        self.assertLess(index['- RULE-SET,AppleProxy,🍎 苹果分流'], index['- RULE-SET,AppleDirect,🍎 苹果直连'])
        self.assertNotIn('- RULE-SET,AppleFlowSiri,🍎 AppleFlow Siri', index)
        self.assertNotIn('- RULE-SET,Apple,🍎 苹果服务', index)
        self.assertLess(index['- AND,((NOT,((DOMAIN-REGEX,.+))),(RULE-SET,GoogleIPs,no-resolve)),🌐 Google'], index['- GEOIP,cn,🎯 全球直连,no-resolve'])
        self.assertLess(index['- RULE-SET,AdsReject,🛑 广告拦截'], index['- RULE-SET,ChinaDomain,🎯 全球直连'])
        self.assertEqual(rules[-1], '- MATCH,🐟 漏网之鱼')

    def test_google_dns_policy_precedes_china_and_wildcard(self):
        baseline = 'dns:\n  respect-rules: false\n  nameserver-policy:\n    "geosite:cn": 223.5.5.5\n    "*": 127.0.0.1:53\nproxies: []\n'
        result = google_dns_policy(baseline)
        self.assertIn('  respect-rules: true\n', result)
        self.assertIn('https://1.1.1.1/dns-query#🌐 Google', result)
        self.assertLess(result.index('rule-set:GoogleDomains'), result.index('geosite:cn'))
        self.assertLess(result.index('rule-set:GoogleDomains'), result.index('"*"'))
        self.assertEqual(google_dns_policy(result), result)

    def test_merged_group_uses_versioned_provider(self):
        self.assertEqual(GENERATED_PROVIDERS['AIAll'], ('AI-Merged.yaml', 'yaml'))
        self.assertEqual(GENERATED_PROVIDERS['MicrosoftDirect'], ('Microsoft-Direct.yaml', 'yaml'))
        self.assertEqual(GENERATED_PROVIDERS['AppleProxy'], ('Apple-Proxy.yaml', 'yaml'))
        self.assertEqual(GENERATED_PROVIDERS['AppleDirect'], ('Apple-Direct.yaml', 'yaml'))
        self.assertNotIn('AppleFlowAI', GENERATED_PROVIDERS)
        self.assertNotIn('AppleFlowSiri', GENERATED_PROVIDERS)

    def test_google_reuses_existing_server_groups(self):
        baseline = '''proxy-groups:
- name: 🖥️ Hhost服务器
  type: fallback
  url: https://www.gstatic.com/generate_204
- name: 🖥️ DMIT服务器
  type: fallback
- name: 🍎 AppleFlow AI
  type: select
- name: 🍎 AppleFlow Siri
  type: select
- name: 🍎 苹果服务
  type: select
- name: Ⓜ️ 微软服务
  type: select
- name: Ⓜ️ 微软云盘
  type: select
- name: 💬 Ai平台
  type: select
- name: GLOBAL
  type: select
  proxies:
  - 🍎 AppleFlow AI
  - 🍎 AppleFlow Siri
  - 🍎 苹果服务
  - Ⓜ️ 微软服务
  - Ⓜ️ 微软云盘
  - 💬 Ai平台
'''
        result = group_block(baseline)
        self.assertIn('  proxies:\n  - 🖥️ Hhost服务器\n  - 🖥️ DMIT服务器\n', result)
        self.assertIn('- name: 🖥️ Hhost服务器\n  type: fallback\n', result)
        self.assertIn('https://cp.cloudflare.com/generate_204', result)
        self.assertNotIn('🍎 AppleFlow AI', result)
        self.assertNotIn('🍎 AppleFlow Siri', result)
        self.assertNotIn('🍎 苹果服务', result)
        self.assertNotIn('Ⓜ️ 微软服务', result)
        self.assertNotIn('Ⓜ️ 微软云盘', result)
        self.assertIn('- name: Ⓜ️ 微软直连\n', result)
        self.assertIn('- name: 🍎 苹果分流\n', result)
        self.assertIn('- name: 🍎 苹果直连\n', result)
        self.assertEqual(group_block(result), result)

if __name__ == '__main__':
    unittest.main()
