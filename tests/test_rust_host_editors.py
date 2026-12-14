"""saw-domains finds editors, tells staging kits, names risky commands and attributes autorun
programs exactly as main does. Each run compares the branches of the system it runs on."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from stayawake.bots.security import hookscript, schedule
from stayawake.bots.security.hygiene import editors, riskycommands, staging_kit
from stayawake.bots.security.hygiene.autorun import provenance
from tests.support.rust_probe import built_example


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class HostEditorsMatchMain(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-domains", "host_editors_probe")

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="host-editors-")).resolve()
        self.addCleanup(shutil.rmtree, self.work, True)
        self.addCleanup(self.unlock)
        self.locked = []

    def unlock(self):
        for path in self.locked:
            path.chmod(0o755)

    def ask(self, cases):
        printed = subprocess.run([str(self.tool)], input="\n".join(json.dumps(c) for c in cases), capture_output=True,
                                 text=True, check=True).stdout.splitlines()
        self.assertEqual(len(printed), len(cases))
        return [json.loads(line) for line in printed]

    def write(self, relative, text=""):
        path = self.work / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode())
        return path

    def editor(self, relative, state="state.vscdb"):
        self.write(f"{relative}/User/settings.json", "{}")
        self.write(f"{relative}/User/globalStorage/{state}")
        (self.work / relative / "User" / "workspaceStorage").mkdir(parents=True)

    def environment(self, home, config=None):
        env = {"HOME": str(home), "PATH": os.environ.get("PATH", "")}
        if config:
            env["XDG_CONFIG_HOME"] = str(config)
        return env

    def test_risky_commands(self):
        rules = ["Bash(npm install:*)", "Bash(FOO=1 /usr/bin/curl -s x)", "npx:*", "Bash()", "Read(~/x)",
                 "  Bash( sudo rm )  ", "\"python3\" -c", "ENV=1 ENV2= ", "/usr/local/bin/", "git push", "Bash(a:b)",
                 "Ünï(code --x)", "x\n", "Bash(make)\n", "go:build", "", "deno run", "Bash('sh' -c)"]
        cases = [{"ask_about": "order"}] + [{"ask_about": "risky", "rule": rule} for rule in rules]
        texts = ["Run NPM then Curl", "python3.11 python", "rm-rf sh.x", "kubectlK", "", "SUDO; dd if=x"]
        cases += [{"ask_about": "anywhere", "text": text} for text in texts]
        expected = [list(riskycommands.ORDER)]
        expected += [[riskycommands.invoked_by(rule), riskycommands.named_in(rule)] for rule in rules]
        expected += [riskycommands.named_anywhere(text) for text in texts]
        self.assertEqual(self.ask(cases), expected)

    def test_finding_editors_under_given_folders(self):
        self.editor("base/Code")
        self.editor("base/MyFork", state="storage.json")
        self.write("base/Code/User/profiles/work/settings.json", "{}")
        self.write("base/Code/User/profiles/work/profile.json", '{"name": " Work "}')
        self.write("base/Code/User/profiles/plain/settings.json", "{}")
        self.write("base/Code/User/profiles/broken/settings.json", "{}")
        self.write("base/Code/User/profiles/broken/profile.json", "{not json")
        self.write("base/Code/User/profiles/number/settings.json", "{}")
        self.write("base/Code/User/profiles/number/profile.json", '{"name": 5}')
        self.write("base/Code/User/profiles/blank/settings.json", "{}")
        self.write("base/Code/User/profiles/blank/profile.json", '{"name": "  "}')
        self.write("base/Code/User/profiles/bom/settings.json", "{}")
        self.write("base/Code/User/profiles/bom/profile.json", b'\xef\xbb\xbf{"name": "B"}')
        (self.work / "base/Code/User/profiles/empty").mkdir()
        self.write("base/Bare/User/settings.json", "{}")
        (self.work / "base/JetBrains").mkdir()
        (self.work / "base/zed").mkdir()
        self.editor("base/Linked")
        outside = self.write("outside/settings.json", "{}")
        linked = self.work / "base/Linked/User/settings.json"
        linked.unlink()
        linked.symlink_to(outside)
        self.write("afile", "x")
        bases = [self.work / "base", self.work / "missing", self.work / "afile", self.work / "base"]
        if os.geteuid() != 0:
            self.editor("base/Locked")
            (self.work / "base/Locked/User").chmod(0)
            self.locked.append(self.work / "base/Locked/User")
        found = editors.installed([Path(b) for b in bases])
        expected = {"editors": [[e.name, str(e.settings)] for e in found.editors],
                    "unreadable": [str(p) for p in found.unreadable], "not_modelled": found.not_modelled}
        self.assertEqual(self.ask([{"ask_about": "editors", "bases": [str(b) for b in bases], "env": {}}]), [expected])

    def test_finding_editors_in_this_systems_folders(self):
        home = self.work / "home"
        self.editor("home/.config/Cursor")
        self.editor("home/.var/app/com.vscodium.codium/config/VSCodium")
        (self.work / "home/.var/app/afile").parent.mkdir(parents=True, exist_ok=True)
        self.write("home/.var/app/afile", "x")
        self.editor("home/snap/code/current/.config/Code")
        self.editor("home/xdg/Windsurf")
        cases, expected = [], []
        for config in [None, home / ".config", home / "xdg"]:
            env = self.environment(home, config)
            with mock.patch.dict(os.environ, env, clear=True):
                from stayawake.utils import appdirs
                folders = [[str(p) for p in appdirs.user_data_dirs()], [str(p) for p in appdirs.sandboxed_data_dirs()]]
                found = editors.installed()
            cases += [{"ask_about": "data_folders", "env": env}, {"ask_about": "editors", "bases": None, "env": env}]
            expected += [folders, {"editors": [[e.name, str(e.settings)] for e in found.editors],
                                   "unreadable": [str(p) for p in found.unreadable], "not_modelled": found.not_modelled}]
        self.assertEqual(self.ask(cases), expected)

    def test_staging_kits(self):
        kit = '{"dependencies": {"axios": "1"}}'
        manifests = {"kit": kit, "both": '{"dependencies": {"axios": "1", "socket.io-client": "2"}}',
                     "other": '{"dependencies": {"axios": "1", "left-pad": "1"}}', "empty": '{"dependencies": {}}',
                     "named": '{"dependencies": {"axios": "1"}, "name": "x"}', "text": "not json", "listed": "[1]",
                     "large": '{"dependencies": {"axios": "1"}}' + " " * 70000, "wide": kit.encode("utf-16"),
                     "flat": '{"dependencies": ["axios"]}'}
        for name, text in manifests.items():
            self.write(f"kits/{name}/package.json", text)
        (self.work / "kits/linkedfile").mkdir()
        (self.work / "kits/linkedfile/package.json").symlink_to(self.work / "kits/kit/package.json")
        (self.work / "kits/linkedfolder").symlink_to(self.work / "kits/kit")
        (self.work / "kits/folder/package.json").mkdir(parents=True)
        (self.work / "kits/pipe").mkdir()
        os.mkfifo(self.work / "kits/pipe/package.json")
        self.write("kits/afile", "x")
        folders = [*manifests, "linkedfile", "linkedfolder", "folder", "pipe", "afile", "missing", "afile/below"]
        if os.geteuid() != 0:
            self.write("kits/locked/package.json", kit)
            (self.work / "kits/locked").chmod(0)
            self.locked.append(self.work / "kits/locked")
            folders.append("locked")
        cases = [{"ask_about": "kits"}] + [{"ask_about": "holds", "folder": str(self.work / "kits" / f)} for f in folders]
        expected = [[[k.manifest, sorted(k.only_keys), sorted(k.packages)] for k in staging_kit.kits()]]
        for folder in folders:
            try:
                expected.append(staging_kit.holds_a_kit(self.work / "kits" / folder))
            except OSError:
                expected.append(["error", "OSError"])
        helds = ['{"dependencies": {"axios": 1}}', '{"dependencies": {"axios": 1}}', '{"dependencies": {"x": 1}}',
                 '{"dependencies": {"axios": 1}, "a": 1}', '{"a": {"axios": 1}}', '{}', '{"dependencies": {"axios": 1, "axios": 2}}']
        names = ["package.json", "other.json", "package.json", "package.json", "package.json", "package.json", "package.json"]
        cases += [{"ask_about": "is_a_kit", "manifest": n, "held": h} for n, h in zip(names, helds)]
        expected += [staging_kit.is_a_kit(n, json.loads(h)) for n, h in zip(names, helds)]
        self.assertEqual(self.ask(cases), expected)

    def test_reading_malformed_kit_data(self):
        texts = ["", "kits: []", "kits: [5]", "kits: [{manifest: a/b, only_keys: [x], packages: [y]}]",
                 "kits: [{manifest: m, only_keys: [], packages: [y]}]", "kits: [{manifest: m, only_keys: [x]}]",
                 "kits: [{manifest: m, only_keys: [x, ''], packages: [y]}]", "kits: [{manifest: m, only_keys: [x], packages: [y]}]"]
        expected = []
        for text in texts:
            data = self.write("kits.yml", text)
            with mock.patch.object(staging_kit, "KITS_FILE", data):
                try:
                    expected.append(len(staging_kit.kits.__wrapped__()))
                except ValueError as error:
                    expected.append(["error", str(error)])
        self.assertEqual(self.ask([{"ask_about": "kits_from_text", "text": t} for t in texts]), expected)

    def test_what_harden_set_beside_a_location(self):
        for name in ["loc.saw-held-2", "loc.saw-held-10", "loc.saw-removing-1", "loc", "other.saw-held-1"]:
            self.write(f"place/{name}")
        self.write("afile", "x")
        locations = [self.work / "place/loc", self.work / "place/other", self.work / "nowhere/loc", self.work / "afile/loc"]
        expected = []
        for location in locations:
            try:
                expected.append([[str(p) for p in staging_kit.held_aside(location)],
                                 [str(p) for p in staging_kit.being_removed(location)]])
            except OSError:
                expected.append(["error", "OSError"])
        self.assertEqual(self.ask([{"ask_about": "beside", "location": str(l)} for l in locations]), expected)

    def test_grading_where_a_program_lives(self):
        home = self.work / "home"
        env = {**self.environment(home), "APPDATA": "C:\\Users\\u\\AppData\\Roaming", "TEMPX": ""}
        paths = ["/usr/bin/x", "~/x/node_modules/a", "~/.npm", "/Applications/X.app/Contents/x", "/tmp/a", "/home/u/.CACHE/x",
                 "/usr/../tmp/x", "//usr/bin/x", "relative/x", "", "~", "/opt/local/bin/y", "/home/u/downloads/x",
                 "C:\\Windows\\System32\\x.exe", "c:/windows/temp/x", "%TEMP%\\x", "%APPDATA%\\x", "%TEMPX%\\x",
                 "C:\\Users\\u\\Downloads\\x", "\\\\server\\share\\x", "\\SystemRoot\\x", "D:\\x\\system32\\y",
                 "C:\\$Recycle.Bin", "%ProgramFiles(x86)%\\a"]
        with mock.patch.dict(os.environ, env, clear=True):
            expected = [provenance.classify_path(p) for p in paths]
        self.assertEqual(self.ask([{"ask_about": "classify", "path": p, "env": env} for p in paths]), expected)

    def test_attributing_an_entry(self):
        env = self.environment(self.work / "home")
        owned = {"dpkg": [0, "coreutils: /usr/bin/x\n"]}
        by_rpm = {"dpkg": [1, ""], "rpm": [0, "  pkg-1.0\r\nother\n"]}
        unowned = {"dpkg": [0, "  \n"], "rpm": [0, "file x is NOT OWNED by any package"]}
        cases = [
            ({"exec_path": None}, {}, False, False), ({"exec_path": ""}, owned, False, False),
            ({"exec_path": "/usr/bin/x"}, owned, False, False), ({"exec_path": "/usr/bin/x"}, by_rpm, False, False),
            ({"exec_path": "/usr/bin/x"}, unowned, False, False), ({"exec_path": "/usr/bin/x"}, {}, False, False),
            ({"exec_path": "/usr/bin/x"}, {"dpkg": [0, ":x"]}, False, False), ({"exec_path": "/srv/x"}, {"dpkg": [None, "a"]}, False, False),
            ({"exec_path": "/tmp/x", "location": "git-hook"}, {}, True, False), ({"exec_path": "/tmp/x"}, {}, True, True),
            ({"exec_path": "/srv/x", "location": "launch-agent"}, {}, False, True),
            ({"exec_path": "/home/linuxbrew/.linuxbrew/Cellar/jq/1.7/bin/jq"}, owned, False, False),
            ({"exec_path": "/usr/local/Cellar/"}, {}, False, False), ({"exec_path": "C:\\Windows\\x.exe"}, by_rpm, False, False),
        ]
        requests, expected = [], []
        for given, outputs, hook, ours in cases:
            entry = {"location": "systemd-user", "path": str(self.work / "unit.service"), "script": "#!/bin/sh", **given}
            seen = []

            def run(argv, outputs=outputs, seen=seen):
                seen.append(argv)
                out = outputs.get(argv[0])
                return None if out is None else subprocess.CompletedProcess(argv, -9 if out[0] is None else out[0], out[1], "")

            with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(provenance, "_run", run), \
                    mock.patch.object(hookscript, "is_installed", lambda script, hook=hook: hook), \
                    mock.patch.object(schedule, "is_ours", lambda path, ours=ours: ours):
                found = provenance.attribute(SimpleNamespace(**{**entry, "path": Path(entry["path"])}))
            requests.append({"ask_about": "attribute", "entry": entry, "outputs": outputs, "hook": hook, "schedule": ours, "env": env})
            expected.append([found.exec_class, found.owner, found.signed, found.attributed, seen])
        self.assertEqual(self.ask(requests), expected)


if __name__ == "__main__":
    unittest.main()
