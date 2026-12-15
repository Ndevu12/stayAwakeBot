"""A signature field the engine cannot use stops its matcher where main's matcher raises, and a heuristic
threshold is read the way main's `int()` reads it."""
import shutil
import unittest

import yaml

from stayawake.bots.security.matchers import REGISTRY
from stayawake.bots.security.signatures import every_signature, load_signatures
from stayawake.bots.security.targets.base import ScanOptions, Target
from tests.support.matcher_findings import snapshot, written
from tests.support.rust_probe import ProbeCase

_HEX_LINE = "var _0x = [" + ",".join('"\\x%02x\\x%02x"' % (i % 256, (i * 7) % 256) for i in range(140)) + "];\n"
_CONTENT = {"id": "a", "category": "c", "severity": "high", "matcher": "content", "confidence": "confirmed",
            "description": "d", "pattern": "evil"}
_LONG_LINE = {"id": "b", "category": "c", "severity": "medium", "matcher": "heuristic", "confidence": "heuristic",
              "kind": "long-line", "threshold": 2000, "file_globs": ["*.js"], "description": "d"}
_CASES = (
    ("pattern-number", dict(_CONTENT, pattern=5), {"a.js": "evil\n"}),
    ("pattern-list", dict(_CONTENT, pattern=["evil"]), {"a.js": "evil\n"}),
    ("pattern-zero", dict(_CONTENT, pattern=0), {"a.js": "evil\n"}),
    ("pattern-false", dict(_CONTENT, pattern=False), {"a.js": "evil\n"}),
    ("prefilter-number", dict(_CONTENT, prefilter=5), {"a.js": "evil\n"}),
    ("prefilter-zero", dict(_CONTENT, prefilter=0), {"a.js": "evil\n"}),
    ("threshold-underscores", dict(_LONG_LINE, threshold="1_000"), {"a.js": _HEX_LINE}),
    ("threshold-float", dict(_LONG_LINE, threshold=1000.7), {"a.js": _HEX_LINE}),
    ("threshold-default", {key: value for key, value in _LONG_LINE.items() if key != "threshold"}, {"a.js": _HEX_LINE}),
    ("threshold-text", dict(_LONG_LINE, threshold="abc"), {"a.js": _HEX_LINE}),
    ("threshold-null", dict(_LONG_LINE, threshold=None), {"a.js": _HEX_LINE}),
    ("threshold-nan", dict(_LONG_LINE, threshold=float("nan")), {"a.js": _HEX_LINE}),
)


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class SignatureFieldsAreReadAsMainReadsThem(ProbeCase):

    def test_each_field_is_used_or_stops_its_matcher_as_main_does(self):
        reported = set()
        for name, signature, files in _CASES:
            folder, written_signatures = self.work / name / "folder", self.work / name / "signatures.yml"
            for rel, text in files.items():
                (folder / rel).parent.mkdir(parents=True, exist_ok=True)
                (folder / rel).write_text(text)
            written_signatures.write_text(yaml.safe_dump({"signatures": [signature]}))
            loaded = load_signatures(str(written_signatures))
            target = Target(folder, folder.name, ScanOptions())
            matcher = signature["matcher"]
            try:
                main = written(REGISTRY[matcher].scan(target, loaded.get(matcher, []), all_signatures=every_signature(loaded))
                               if matcher == "heuristic" else REGISTRY[matcher].scan(target, loaded.get(matcher, [])))
            except (TypeError, ValueError):
                main = None
            request = {"kind": "scan", "matcher": matcher, "signatures": str(written_signatures), "exec_sink": False,
                       "ephemeral_runner": False, **dict(snapshot(target), scan_build_outputs=False)}
            [answer] = self.probe([request])
            with self.subTest(case=name):
                if main is None:
                    field = name.split("-")[0]
                    self.assertIn(f"the {field} of {signature['id']}", answer["error"])
                else:
                    self.assertEqual(answer, main)
                    reported.update(name for _ in main)
        self.assertEqual(reported, {"prefilter-zero", "threshold-underscores", "threshold-float"})

if __name__ == "__main__":
    unittest.main()
