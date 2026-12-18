# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
TOOL = HERE.parents[1] / 'tools/check_microlink_policy.py'


class Policy(unittest.TestCase):
    def setUp(self):
        self.policy = json.loads((HERE / 'grants.example.json').read_text())

    def check(self, ok=False, raw=None):
        result = subprocess.run([sys.executable, TOOL, '100.64.1.1', '100.64.1.2:22', '100.64.1.3:2222'],
                                input=raw or json.dumps(self.policy), text=True, capture_output=True)
        self.assertEqual(result.returncode, 0 if ok else 1, result.stderr)
        self.assertNotIn('100.64.', result.stderr + result.stdout)

    def test_complete_policy(self):
        self.check(True)
        self.policy['grants'].pop()
        self.check()

    def test_additive_grants(self):
        grants = self.policy['grants']
        for rule in (grants[0].copy(), {'src': ['*'], 'dst': ['*'], 'ip': ['*']},
                     {'src': ['100.64.1.1'], 'dst': ['100.64.1.2'], 'ip': ['tcp:443']},
                     {'src': ['100.64.1.1'], 'dst': ['100.64.1.4'], 'ip': ['tcp:22']},
                     {'src': ['100.64.1.9'], 'dst': ['100.64.1.2'], 'ip': ['tcp:22']}):
            grants.append(rule)
            self.check()
            grants.pop()
        self.policy['acls'] = [{'action': 'accept', 'src': ['*'], 'dst': ['*:*']}]
        self.check()

    def test_partially_overlapping_rules(self):
        policy = self.policy
        policy['tests'][0]['accept'].append('100.64.1.2:443')
        policy['grants'].append({'src': ['100.64.1.1'], 'dst': ['100.64.1.2'], 'ip': ['tcp:22', 'tcp:443']})
        result = subprocess.run([sys.executable, TOOL, '100.64.1.1', '100.64.1.2:22', '100.64.1.3:2222',
                                 '100.64.1.2:443'], input=json.dumps(policy), text=True, capture_output=True)
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_misleading_tests(self):
        self.policy['tests'][0]['deny'].append('100.64.1.2:22')
        self.check()
        del self.policy['tests']
        self.check()

    def test_unsupported_or_ambiguous(self):
        self.check(raw='{"grants": [],' + json.dumps(self.policy)[1:])
        self.check(raw='{}')
        self.check(raw='not a policy')
        self.policy['grants'][0]['ip'] = ['22']
        self.check()
        self.policy['grants'][0]['ip'] = ['udp:22']
        self.check()
        self.policy['grants'][0]['ip'] = ['tcp:22', 'tcp:2222']
        self.check()


if __name__ == '__main__':
    unittest.main()
