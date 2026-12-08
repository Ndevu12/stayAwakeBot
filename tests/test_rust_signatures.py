"""saw-detect loads the signature database, and refuses a malformed one, exactly as main does."""
import json
import shutil
import unittest

import yaml

from stayawake.bots.security.signatures import load_signatures
from tests.support.detect_probe import REPO_ROOT, DetectProbeCase

PACKAGED = REPO_ROOT / "src" / "stayawake" / "bots" / "security" / "data" / "signatures.yml"


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class SignaturesMatchMain(DetectProbeCase):

    def test_the_packaged_signatures_load_as_main_loads_them(self):
        main = json.loads(json.dumps(list(load_signatures().items()), default=str))
        rust = json.loads(self.probe([{"kind": "signatures"}, {"kind": "signatures", "path": str(PACKAGED)}])[0])
        self.assertEqual(json.dumps(rust), json.dumps(main))

    def test_a_malformed_database_is_refused_with_mains_words(self):
        good = {"id": "a", "category": "c", "severity": "high", "matcher": "content", "description": "d",
                "confidence": "confirmed"}
        databases = {
            "empty": "", "no-list": "version: 1\n", "empty-list": "signatures: []\n",
            "missing": yaml.safe_dump({"signatures": [{"id": "x", "matcher": "content"}]}, sort_keys=False),
            "missing-id": yaml.safe_dump({"signatures": [{"category": "c", "severity": 2}]}, sort_keys=False),
            "duplicate": yaml.safe_dump({"signatures": [good, good]}, sort_keys=False),
            "matcher": yaml.safe_dump({"signatures": [dict(good, matcher="regex")]}, sort_keys=False),
            "remediation": yaml.safe_dump({"signatures": [dict(good, remediation="delete")]}, sort_keys=False),
            "confidence": yaml.safe_dump({"signatures": [dict(good, confidence="sure")]}, sort_keys=False),
            "fine": yaml.safe_dump({"signatures": [dict(good, remediation=None), dict(good, id="b", matcher="symlink")]},
                                   sort_keys=False),
        }
        requests, expected = [], []
        for name, text in databases.items():
            path = self.work / f"{name}.yml"
            path.write_text(text, encoding="utf-8")
            requests.append({"kind": "signatures", "path": str(path)})
            try:
                expected.append(json.loads(json.dumps(list(load_signatures(path).items()))))
            except ValueError as error:
                expected.append({"error": str(error)})
        answers = [answer if isinstance(answer, dict) else json.loads(answer) for answer in self.probe(requests)]
        self.assertEqual(answers, expected)


if __name__ == "__main__":
    unittest.main()
