"""saw-act changes an agent's configuration text exactly as main's `saw harden` does, a standing rule
taken out, a setting set or read and rules put back, and reports the agent passes in main's words."""
import json
import os
import shutil
import subprocess
import unittest

from stayawake.bots.security import harden
from stayawake.bots.security.harden import approvals
from tests.support.rust_probe import built_example

TEXTS = [
    "", "{}", '{"allow": []}', '{"allow": ["a"]}', '{"allow": ["a", "b"]}', '{"allow": ["b", "a"]}', '{"allow": ["a","a"]}',
    '{"allow" : [\n  "a" ,\n  "b"\n]}', '{"allow":["x"],"allow":["a"]}', '{"note": "a", "allow": ["a"]}',
    '{"allow": ["x", "a"], "note": "a", "y": 1}', '{\r\n "allow": [\r\n  "a",\r\n  "b"\r\n ]\r\n}',
    '{"allow": ["\\u00e9"]}', '{"allow": ["é"]}', '{"allow": ["a\\"b"]}', '{"allow": ["Bash(rm:*)", "Bash(ls)"]}',
    '{"Allow": ["a"]}', '{"allow":　["a",　"b"]}', '{"approval_policy": "never"}', '{"approval_policy" : "x", "approval_policy": "y"}',
    'approval_policy = "never"\n', 'approval_policy="never"', 'approval_policy = never\n', 'xapproval_policy = "a"\n',
    '"approval_policy"\t=\t"a"', '{"defaultMode": "bypassPermissions", "defaultmode": "auto"}', '{"approval_policy": ""}',
    '{"approval_policy": "a\\"b"}', 'sandbox = "off"\nsandbox_mode = "none"\n', '{"sandbox": {"mode": "off"}}',
]
RULES = ["a", "b", "x", "é", 'a"b', "Bash(rm:*)", "Bash(ls)", "", " a", "a.b", "\\", "\U0001f600"]
KEYS = ["approval_policy", "defaultmode", "sandbox", "sandbox_mode", "allow", "a.b", ""]
VALUES = ["on-request", "", 'a"b', "é", 5, None, True, [1, "x"], {"a": 1.5}]


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class AgentConfigEditsMatchMain(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-cli", "harden_probe")

    def ask(self, requests):
        printed = subprocess.run([str(self.tool)], input="\n".join(json.dumps(r) for r in requests), capture_output=True,
                                 text=True, check=True).stdout.splitlines()
        self.assertEqual(len(printed), len(requests))
        return [json.loads(line) for line in printed]

    def test_taking_a_rule_out(self):
        requests = [{"ask": "agent_edit", "op": "without", "text": t, "rule": r} for t in TEXTS for r in RULES]
        self.assertEqual(self.ask(requests), [approvals._without(r["text"], r["rule"]) for r in requests])

    def test_setting_a_setting(self):
        cases = [(t, k, v) for t in TEXTS for k in KEYS for v in VALUES]
        requests = [{"ask": "agent_edit", "op": "set_scalar", "text": t, "key": k, "literal": json.dumps(v)} for t, k, v in cases]
        self.assertEqual(self.ask(requests), [approvals._set_scalar(t, k, v) for t, k, v in cases])

    def test_reading_a_setting(self):
        requests = [{"ask": "agent_edit", "op": "was_scalar", "text": t, "key": k} for t in TEXTS for k in KEYS]
        self.assertEqual(self.ask(requests), [approvals._was_scalar(r["text"], r["key"]) for r in requests])

    def test_putting_rules_back(self):
        lists = [[], ["a"], ["a", "b"], ["é", 'a"b'], ["\U0001f600", ""]]
        requests = [{"ask": "agent_edit", "op": "put_rules_back", "text": t, "rules": rules} for t in TEXTS for rules in lists]
        self.assertEqual(self.ask(requests), [approvals._put_rules_back(r["text"], r["rules"]) for r in requests])

    def test_the_report_lines(self):
        """Each line follows main's `run` and `take_back` for every outcome a pass can have."""
        settled_cases = [None, [], ["withdrawn"], ["already-safe"], ["not-written"], ["withdrawn", "not-written"]]
        back_cases = [None, {"failed": [], "unreadable_record": False}, {"failed": ["/x"], "unreadable_record": False},
                      {"failed": [], "unreadable_record": True}, {"failed": ["/x"], "unreadable_record": True}]
        requests = [{"ask": "agent_lines", "states": states, "back": back} for states in settled_cases for back in back_cases]
        expected = []
        for request in requests:
            states, back = request["states"], request["back"]
            settled = []
            if states is not None and approvals.WITHDRAWN in states:
                settled.append(harden._AGENTS_FIXED)
            if states is None or approvals.NOT_WRITTEN in states:
                settled.append(harden._AGENTS_STUCK)
            if back is None or back["unreadable_record"]:
                line = harden._AGENTS_NOT_LOOKED_UP
            elif back["failed"]:
                line = harden._AGENTS_NOT_BACK
            else:
                line = None
            expected.append({"settled": settled, "taken_back": line})
        self.assertEqual(self.ask(requests), expected)


if __name__ == "__main__":
    unittest.main()
