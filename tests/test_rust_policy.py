"""The engine's one policy resolver reads a run's config as main's scan reads it."""
import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security import config as main_config
from stayawake.bots.security import hookscript
from stayawake.bots.security.service.config import _as_bool, _options, jobs_setting
from stayawake.bots.security.signatures import every_signature, load_signatures
from tests.support.rust_probe import built_example

FULL = "AB" * 20
SIGNATURES = ("signatures:\n  - {id: own-one, category: c, severity: high, matcher: content, description: d, confidence: heuristic}\n"
              "  - {id: own-two, category: c, severity: low, matcher: filename, description: d, confidence: confirmed}\n")
CONFIGS = {
    "no config at all": None,
    "an empty config": "",
    "a config that is zero": "0\n",
    "a config that is a text": "just words\n",
    "a config that is a list": "- a\n",
    "unreadable YAML": "a: [\n",
    "two documents": "a: 1\n---\nb: 2\n",
    "text that is not UTF-8": b"a: \xff\n",
    "lines that end in CR LF": "settings:\r\n  deep: true\r\n",
    "an allowlist that is a mapping": "allowlist: {signature: x}\n",
    "a rule naming a commit and a path": f"allowlist:\n  - {{signature: x, commit: {FULL}, path_glob: '*'}}\n",
    "a rule naming a short commit": "allowlist:\n  - {signature: x, commit: abc123}\n",
    "a rule that is a text": "allowlist:\n  - x\n",
    "rules saw applies": f"allowlist:\n  - {{signature: x, commit: {FULL}}}\n  - {{signature: y, path_glob: 'src/*'}}\n  - {{bogus: 1}}\n",
    "an empty allowlist": "allowlist: []\n",
    "switches written as text": 'settings:\n  deep: "Yes "\n  history: "\\x1ctrue"\n  external_audit: "off"\n'
                                '  dependency_advisories: nope\n  scan_build_outputs: 1\n  require_db: "ON"\n',
    "folders given as a text and a mapping": "settings:\n  exclude_dirs: abc\n  keep_dirs: {x: 1, 5: 2}\n",
    "folders that are not all texts": "settings:\n  exclude_dirs: [vendor, 5, true, .saw]\n  scan_build_outputs: true\n",
    "folders holding a list": "settings:\n  exclude_dirs: [[a]]\n",
    "build outputs read": "settings:\n  scan_build_outputs: true\n",
    "numbers written as text and fractions": "settings:\n  max_file_bytes: ' 1_000 '\n  remote_clone_depth: 7.9\n  jobs: '  3 '\n",
    "a worker count of auto": "settings:\n  jobs: AUTO\n",
    "a worker count below one": "settings:\n  jobs: -5\n",
    "a worker count that is not a number": "settings:\n  jobs: many\n",
    "a size that is null": "settings:\n  max_file_bytes: null\n",
    "settings that are a list": "settings: [deep]\n",
    "signatures of the operator's own": "settings:\n  signatures_path: SIGNATURES\n",
    "signatures named by a number": "settings:\n  signatures_path: 5\n",
    "an infinite worker count": "settings:\n  jobs: .inf\n",
    "a worker count that is not a number at all": "settings:\n  jobs: .nan\n",
    "signatures whose ids are one number": "settings:\n  signatures_path: NUMBERS\n",
    "signatures with a list for an id": "settings:\n  signatures_path: LISTED\n",
}
SWITCHES = {"no_advisories": True, "external_audit": True, "deep": True, "history": True}



def folder_names(members: set) -> list:
    """List the members of a folder set that can name a folder. Takes the set. Returns its texts, sorted."""
    return sorted(member for member in members if isinstance(member, str))

class ThePolicyIsResolvedAsMainResolvesIt(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-engine", "policy_probe")

    def setUp(self):
        self.work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)
        (self.work / "own.yml").write_text(SIGNATURES)
        (self.work / "numbers.yml").write_text(SIGNATURES.replace("own-one", "1").replace("own-two", "1.0"))
        (self.work / "listed.yml").write_text(SIGNATURES.replace("own-one", "[a]"))

    def config(self, name: str, text) -> str | None:
        """Write a case's config. Takes the case name and its text. Returns its path, None for none."""
        if text is None:
            return None
        path = self.work / f"{len(list(self.work.iterdir()))}.yml"
        if isinstance(text, str):
            for word, name in (("SIGNATURES", "own.yml"), ("NUMBERS", "numbers.yml"), ("LISTED", "listed.yml")):
                text = text.replace(word, str(self.work / name))
            text = text.encode()
        path.write_bytes(text)
        return str(path)

    def mains(self, request: dict) -> dict:
        """Resolve a request with main's scan. Takes the request. Returns its notices and policy."""
        notices = io.StringIO()
        installed = request["installed_with"]
        with contextlib.chdir(request["working_folder"]), contextlib.redirect_stderr(notices), \
                mock.patch.object(hookscript, "_record", lambda: installed and {"saw": "/usr/local/bin/saw", "config": installed}):
            try:
                cfg = main_config.resolve_config(request["named"], act_on=request["acts_on"])
                policy = None if cfg is None else self.mains_policy(cfg, request)
            except Exception:
                policy = "main stops"
        return {"notices": notices.getvalue().splitlines(), "policy": policy}

    @staticmethod
    def mains_policy(cfg: dict, request: dict) -> dict:
        """Read the policy main builds from a config. Takes the config and the request. Returns it."""
        settings = cfg.get("settings", {})
        opts = _options(settings, **{name: on for name, on in request["switches"].items() if name != "jobs"})
        jobs = request["switches"].get("jobs")
        installed = request["installed_with"]
        named = request["named"] and str(Path(request["working_folder"]) / request["named"])
        named = named or (installed if installed and Path(installed).is_absolute() and Path(installed).is_file() else None)
        return {"config": named, "exclude_dirs": folder_names(opts.exclude_dirs), "keep_dirs": folder_names(opts.keep_dirs),
                "max_file_bytes": opts.max_file_bytes, "remote_clone_depth": opts.remote_clone_depth,
                "scan_build_outputs": opts.scan_build_outputs, "deep": opts.deep, "history": opts.history,
                "dependency_advisories": opts.dependency_advisories, "external_audit": opts.external_audit,
                "jobs": jobs if jobs is not None else jobs_setting(settings), "require_db": _as_bool(settings.get("require_db"), False),
                "allowlist": cfg.get("allowlist") or [],
                "signatures": [s["id"] for s in every_signature(load_signatures(settings.get("signatures_path")))]}

    def requests(self) -> dict:
        """Build every request. Returns them by name."""
        folder = self.work / "with-a-config"
        (folder / "config").mkdir(parents=True)
        (folder / "config" / "security.yml").write_text("allowlist: [{signature: x}]\n")
        base = {"installed_with": None, "working_folder": str(self.work), "acts_on": "the current repository", "switches": {}}
        made = {name: {**base, "named": self.config(name, text)} for name, text in CONFIGS.items()}
        installed = self.config("installed", "allowlist:\n  - {signature: z}\n")
        made.update({
            "a config sits in the folder the run works in": {**base, "named": None, "working_folder": str(folder)},
            "a named config that does not exist": {**base, "named": str(self.work / "absent.yml"), "acts_on": "the repositories named"},
            "a named config that is a folder": {**base, "named": str(folder)},
            "the config the hooks were installed with": {**base, "named": None, "installed_with": installed},
            "an installed config that is gone": {**base, "named": None, "installed_with": str(self.work / "gone.yml")},
            "every switch given": {**base, "named": None, "switches": SWITCHES},
            "an infinite worker count with -j given": {**base, "named": made["an infinite worker count"]["named"], "switches": {"jobs": 4}},
            "a worker count with -j given": {**base, "named": made["a worker count below one"]["named"], "switches": {"jobs": 2}},
            "a relative installed config": {**base, "named": None, "working_folder": str(folder), "installed_with": "config/security.yml"},
            "a named config given from the working folder": {**base, "named": "config/security.yml", "working_folder": str(folder)},
            "a named config wins over the installed one": {**base, "named": made["rules saw applies"]["named"], "installed_with": installed},
        })
        return made

    def test_every_request_resolves_as_main_resolves_it(self):
        made = self.requests()
        lines = "\n".join(json.dumps(request) for request in made.values())
        answers = subprocess.run([str(self.tool)], input=lines, capture_output=True, text=True, check=True).stdout.splitlines()
        self.assertEqual(len(answers), len(made))
        for (name, request), answer in zip(made.items(), answers):
            with self.subTest(case=name):
                rust, main = json.loads(answer), self.mains(request)
                if main["policy"] == "main stops":
                    self.assertIsNone(rust["policy"])
                    self.assertEqual(rust["notices"][:-1], main["notices"])
                    self.assertTrue(rust["notices"][-1].startswith("error: "))
                else:
                    self.assertEqual(rust, main)


if __name__ == "__main__":
    unittest.main()
