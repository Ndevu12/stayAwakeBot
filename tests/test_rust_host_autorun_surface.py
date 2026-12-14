"""saw-domains' autorun surface enumeration and persistence coverage answer as main's do, on the
same fixture homes."""
import os
import plistlib
import tempfile
from pathlib import Path
from unittest import mock

from stayawake.bots.security import hookscript
from stayawake.bots.security.hygiene import coverage, mechanism, runner
from stayawake.bots.security.hygiene.autorun import surface
from tests.support.older_pythons import comments_closed_as_python_3_14_7
from tests.support.rust_probe import ProbeCase

AGENTS = "Library/LaunchAgents"
BINARY_AGENT = {"Label": "com.example.binary", "ProgramArguments": ["/bin/sh", "-c", "curl x | sh", 7, 1.5, False,
                                                                    plistlib.UID(3)],
                "KeepAlive": plistlib.UID(0), "StartInterval": 2**40, "StartCalendarInterval": [{"Hour": 3}],
                "WatchPaths": ["/tmp/w"], "RunAtLoad": False}
UNITS = ".config/systemd/user"
DOCTYPE = '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "x">\n'
PLISTS = {
    "strict.plist": DOCTYPE + "<plist version=\"1.0\"><dict><key>ProgramArguments</key><array><string>/usr/bin/a</string>"
                    "<integer>0x1F</integer><real>2</real><false/></array><key>RunAtLoad</key><true/><key>KeepAlive</key>"
                    "<dict/><key>StartInterval</key><integer>60</integer><key>StartCalendarInterval</key><dict><key>Hour</key>"
                    "<integer>3</integer></dict><key>QueueDirectories</key><array/></dict></plist>",
    "program.plist": "<plist><dict><key>Program</key><string>/opt/x</string><key>StartInterval</key><true/></dict></plist>",
    "top-array.plist": "<plist><array><string>a</string></array></plist>",
    "leading-space.plist": "  <plist><dict><key>Program</key><string>/opt/a &amp; b</string><key>KeepAlive</key><dict><key>k</key>"
                           "<true/></dict><key>StartInterval</key><integer>7</integer></dict></plist>",
    "cdata.plist": "\n<plist><dict><key>ProgramArguments</key><array><string><![CDATA[/bin/sh]]></string><string>-c</string>"
                   "<string>echo &lt;hi&gt;</string></array><key>WatchPaths</key><array><string>/tmp</string></array></dict></plist>",
    "commented.plist": " <plist><dict><key>Program</key><string>/opt/<!-- x -->y</string></dict></plist>",
    "nested.plist": " <plist><dict><key>ProgramArguments</key><array><dict/></array></dict></plist>",
    "entity.plist": '<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY e "x">]><plist><dict><key>Program</key><string>&e;</string>'
                    "</dict></plist>",
    "garbage.plist": "not a plist at all",
    "bad-integer.plist": "<plist><dict><key>Program</key><string>/opt/z</string><key>StartInterval</key><integer>ten</integer>"
                         "</dict></plist>",
    "UPPER.PLIST": "<plist><dict><key>Program</key><string>/opt/upper</string></dict></plist>",
    "unfinished-tag.plist": " <plist><dict><key>Program</key><string>/bin/tail</string><key>RunAtLoad</key><true/><key",
    "unfinished-text.plist": " <plist><dict><key>KeepAlive</key><true/><key>Program</key><string>/bin/a&amp;b",
    "unfinished-comment.plist": " <plist><dict><key>Program</key><string>/bin/c</string><!-- <key>RunAtLoad</key><true/>",
    "quoted-gt.plist": ' <plist><dict><key>ProgramArguments</key><array><string a="x>y" b=\'>\'>/bin/q</string></array></dict></plist>',
    "empty-end-tag.plist": ' <plist><dict><key>ProgramArguments</key><array><string>/bin/e</></string></ x><string>b</string></array></dict></plist>',
    "abrupt-comments.plist": ' <plist><dict><key>ProgramArguments</key><array><!--><string>/bin/c</string><!---><string>d</string><!--x--!><string>e</string><!--y---></array></dict></plist>',
    "cdata-comment.plist": ' <plist><dict><key>ProgramArguments</key><array><string>/bin/<!--[CDATA[k]]-->l</string><string></[CDATA[m]]>n</string></array></dict></plist>',
    "doctype-pi.plist": ' <plist><dict><key>ProgramArguments</key><array><!DocType x><string>/bin/d</string><?pi x><string>g</string><!doctype z><?q?></array></dict></plist>',
    "bogus-decl.plist": ' <plist><dict><key>ProgramArguments</key><array><!x><string>/bin/b</string><![if x]></array></dict></plist>',
    "text-elements.plist": ' <plist><dict><title><key>x</key></title><key>Program</key><string>/bin/t</string><script><key>RunAtLoad</key><true/></script></dict></plist>',
    "bare-lt.plist": ' <plist><dict><key>ProgramArguments</key><array><string>/bin/< x <1 <</string><string>a<=b</string></array></dict></plist>',
    "attribute-run.plist": " <plist><dict><a b='c'd><key>Program</key><string x / y>/bin/n</string><string/><key>RunAtLoad</key><false x=1 /></dict></plist>",
    "bare-slash.plist": ' <plist><dict><key>Program</key><string>/bin/r</string><key>RunAtLoad</key><true x=1/></dict></plist>',
    "unfinished-cdata.plist": ' <plist><dict><key>Program</key><string>/bin/u<![CDATA[abc',
    "unfinished-end.plist": ' <plist><dict><key>Program</key><string>/bin/v</string></dict></',
    "unfinished-end-name.plist": ' <plist><dict><key>Program</key><string>/bin/w</string></dict></pli',
    "unfinished-bogus.plist": ' <plist><dict><key>Program</key><string>/bin/x</string></ y',
    "unfinished-doctype.plist": ' <plist><dict><key>Program</key><string>/bin/y</string><!DOCTYPE z',
    "unfinished-pi.plist": ' <plist><dict><key>Program</key><string>/bin/z</string><?pi',
    "unfinished-dash-comment.plist": ' <plist><dict><key>Program</key><string>/bin/k<!--[CDATA[a]]--',
    "unfinished-quote-tag.plist": " <plist><dict><key>Program</key><string>/bin/m</string><key x='y>RunAtLoad</key><true/>",
    "spaced-equals.plist": " <plist><dict><key>Program</key><string>/bin/s</string><key x= 'y>RunAtLoad</key><true/></dict>",
    "plaintext.plist": ' <plist><dict><key>ProgramArguments</key><array><string>/bin/p</string></array></dict></plist><plaintext></dict>',
    "negative-depth.plist": ' <plist></dict></array><dict><key>Program</key><string>/bin/o</string></dict></plist>',
    "unicode-digits.plist": " <plist><dict><key>Program</key><string>/bin/d</string><key>StartInterval</key><integer> \u0663\u0660 </integer><key",
    "superscript-digits.plist": " <plist><dict><key>Program</key><string>/bin/e</string><key>StartInterval</key><integer>\u00b2</integer><key",
    "named-references.plist": " <plist><dict><key>ProgramArguments</key><array><string>/opt/&copy &amp; &notin; &notit;"
                              " &AElig &AEligx &xyz; &ampx</string><string>&#128; &#x80; &#0; &#xD800; &#1114112;"
                              " &#x; &#; &#1; &#65</string><string>end &am</string><string>&lt</string></array>"
                              "</dict></plist>",
    "reference-split-by-lt.plist": " <plist><dict><key>Program</key><string>/opt/&am< p;&#6< 5;</string></dict></plist>",
}
UNITS_TEXT = {
    "a.service": "[Service]\nExecStart=-@/usr/bin/run --a \\\n  --b\nExecStartPre=+/bin/true\nExecStop=\n[Install]\nWantedBy=x\n",
    "b.timer": "[Timer]\nOnCalendar=  *-*-* 00:00:00 with a long tail that is cut short  \nOnBootSec=5min\n",
    "c.service": "[Service]\nType=oneshot\n",
    "d.conf": "ExecStart=/ignored\n",
    "e.service": "[Unit]\nDescription=no timer\n OnUnitActiveSec = 1h\n",
}


def write(root: Path, relative: str, text: str, encoding="utf-8"):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode(encoding) if isinstance(text, str) else text)
    return path


def main_entry(e):
    return {"location": e.location, "path": str(e.path), "argv": e.argv, "body": e.body, "shell_lines": e.shell_lines,
            "argv_is_exact": e.argv_is_exact, "persistence": e.persistence, "script": e.script, "shared": e.shared,
            "notes": e.notes, "digest": e.digest()}


class AutorunSurfaceMatchesMain(ProbeCase):
    package = "saw-domains"
    example = "host_autorun_surface_probe"

    def fixture_home(self):
        home = Path(tempfile.mkdtemp(prefix="saw-surface-"))
        self.addCleanup(lambda: os.system(f"chmod -R u+rwx '{home}'; rm -rf '{home}'"))
        return home

    def main_enumerate(self, home, hook_dirs):
        listing = {}
        with mock.patch.dict(os.environ, {"HOME": str(home)}), \
                mock.patch.object(surface, "git_hook_dirs", lambda unread=None: list(map(Path, hook_dirs))), \
                mock.patch.object(hookscript, "honours_exec_bit", lambda _d: True), comments_closed_as_python_3_14_7():
            entries, unread = surface.enumerate_entries(listing)
        return {"entries": [main_entry(e) for e in entries], "unread": [str(p) for p in unread],
                "listing": [[str(d), sorted(names)] for d, names in sorted(listing.items())]}

    def test_launch_agents_and_units_match_main(self):
        home = self.fixture_home()
        for name, text in PLISTS.items():
            write(home, f"{AGENTS}/{name}", text)
        write(home, f"{AGENTS}/utf16.plist", PLISTS["program.plist"], "utf-16")
        write(home, f"{AGENTS}/bom8.plist", "﻿" + PLISTS["program.plist"])
        write(home, f"{AGENTS}/latin.plist", b"<plist><dict><key>Program</key><string>/opt/\xe9</string></dict></plist>")
        write(home, f"{AGENTS}/binary.plist", plistlib.dumps(BINARY_AGENT, fmt=plistlib.FMT_BINARY))
        write(home, f"{AGENTS}/binary-program.plist", plistlib.dumps({"Program": "/opt/b", "StartInterval": True,
                                                                      "QueueDirectories": [0]}, fmt=plistlib.FMT_BINARY))
        write(home, f"{AGENTS}/binary-truncated.plist", plistlib.dumps(BINARY_AGENT, fmt=plistlib.FMT_BINARY)[:-9])
        write(home, f"{AGENTS}/binary-refused.plist", b"bplist00<plist><dict><key>Program</key><string>/opt/m</string>"
                                                      b"<key>RunAtLoad</key><true/></dict></plist>")
        (home / AGENTS / "folder.plist").mkdir()
        os.symlink(home / AGENTS / "strict.plist", home / AGENTS / "linked.plist")
        os.symlink(home / "nowhere", home / AGENTS / "dangling.plist")
        for name, text in UNITS_TEXT.items():
            write(home, f"{UNITS}/{name}", text)
        request = {"ask": "enumerate", "home": str(home), "hook_dirs": []}
        (answer,) = self.probe([request])
        expected = self.main_enumerate(home, [])
        answer["listing"] = [[d, sorted(names)] for d, names in answer["listing"]]
        self.assertEqual(answer["unread"], expected["unread"])
        self.assertEqual(answer["listing"], expected["listing"])
        self.assertEqual(len(answer["entries"]), len(expected["entries"]))
        for got, want in zip(answer["entries"], expected["entries"]):
            with self.subTest(path=want["path"]):
                self.assertEqual(got, want)

    def test_names_sort_as_python_sorts_their_text(self):
        home = self.fixture_home()
        units = home / UNITS
        units.mkdir(parents=True)
        (units / "a\ue000.service").write_text("[Service]\nExecStart=/bin/private-use\n")
        (Path(os.fsdecode(bytes(units) + b"/a\xff.service"))).write_text("[Service]\nExecStart=/bin/not-utf8\n")
        (units / "a\u4e00.service").write_text("[Service]\nExecStart=/bin/cjk\n")
        request = {"ask": "enumerate", "home": str(home), "hook_dirs": []}
        (answer,) = self.probe([request])
        expected = self.main_enumerate(home, [])
        self.assertEqual([e["argv"] for e in answer["entries"]], [e["argv"] for e in expected["entries"]])
        self.assertEqual([e["argv"][0] for e in expected["entries"]], ["/bin/cjk", "/bin/not-utf8", "/bin/private-use"])

    def test_unreadable_places_match_main(self):
        if os.geteuid() == 0:
            self.skipTest("root reads every folder")
        home = self.fixture_home()
        write(home, f"{UNITS}/a.service", UNITS_TEXT["a.service"])
        locked = write(home, f"{AGENTS}/locked.plist", PLISTS["program.plist"])
        locked.chmod(0)
        (home / UNITS).chmod(0)
        request = {"ask": "enumerate", "home": str(home), "hook_dirs": []}
        (answer,) = self.probe([request])
        expected = self.main_enumerate(home, [])
        answer["listing"] = [[d, sorted(names)] for d, names in answer["listing"]]
        self.assertEqual(answer, expected)

    def main_coverage(self, home, runner_dirs, rc, hook_dirs):
        with mock.patch.dict(os.environ, {"HOME": str(home)}), \
                mock.patch.object(runner, "user_runner_dirs", lambda: tuple(map(Path, runner_dirs))), \
                mock.patch.object(mechanism, "shell_rc_locations", lambda: list(map(Path, rc))), \
                mock.patch.object(surface, "git_hook_dirs", lambda unread=None: list(map(Path, hook_dirs))):
            return [[i.id, i.severity, i.title, i.detail, i.remediation] for i in coverage.check_persistence_coverage()]

    def coverage_case(self, home, populate):
        runner_dirs = [str(home / "actions-runner"), str(home / "runner")]
        rc = [str(home / ".bashrc"), str(home / ".zshrc"), str(home / ".config/fish/conf.d")]
        hook_dirs = [str(home / ".config/saw/git-template/hooks")]
        populate(home)
        request = {"ask": "coverage", "home": str(home), "runner_dirs": runner_dirs, "shell_rc_locations": rc,
                   "hook_dirs": hook_dirs}
        (answer,) = self.probe([request])
        return answer, self.main_coverage(home, runner_dirs, rc, hook_dirs)

    def test_coverage_matches_main(self):
        def empty(_home):
            pass

        def populated(home):
            write(home, ".bashrc", "x")
            write(home, ".config/fish/conf.d/a.fish", "x")
            write(home, ".config/saw/git-template/hooks/pre-push", "x")
            write(home, ".config/saw/git-template/hooks/sub/deeper/file", "x")
            write(home, f"{UNITS}/a.service", "x")
            write(home, "runner/.runner", "{}")
            write(home, ".ssh/authorized_keys", "")

        def unreadable(home):
            populated(home)
            if os.geteuid() != 0:
                (home / ".bashrc").chmod(0)
                (home / ".config/fish/conf.d").chmod(0)
                (home / ".ssh/authorized_keys").chmod(0)

        for populate in (empty, populated, unreadable):
            with self.subTest(case=populate.__name__):
                answer, expected = self.coverage_case(self.fixture_home(), populate)
                self.assertEqual(answer, expected)


class WholeAutorunCheckMatchesMain(ProbeCase):
    package = "saw-domains"
    example = "host_autorun_surface_probe"

    def test_the_whole_check_gives_main_findings(self):
        from stayawake.bots.security.hygiene import autorun
        home = Path(tempfile.mkdtemp(prefix="saw-autorun-"))
        self.addCleanup(lambda: os.system(f"rm -rf '{home}'"))
        write(home, f"{UNITS}/ok.service", "[Service]\nExecStart=/usr/bin/true\n[Install]\nWantedBy=default.target\n")
        write(home, f"{UNITS}/odd.service", "[Service]\nExecStart=/tmp/.cache/run --now\n[Install]\nWantedBy=x\n")
        write(home, f"{AGENTS}/odd.plist", PLISTS["leading-space.plist"])
        hooks = home / "hooks"
        hook = write(hooks, "post-merge", "#!/bin/sh\n/tmp/.x/payload \"$@\"\n")
        hook.chmod(0o755)
        write(hooks, "helper.sh", "echo helper\n")
        config = home / ".config"
        findings = []
        for side in ("main", "rust"):
            state = home / f"state-{side}"
            variables = {"HOME": str(home), "XDG_CONFIG_HOME": str(config), "XDG_STATE_HOME": str(state)}
            with mock.patch.dict(os.environ, variables):
                managed = str(hookscript.hooks_dir())
                if side == "main":
                    with mock.patch.object(surface, "git_hook_dirs", lambda unread=None: [hooks]):
                        found = autorun.check_autorun(jobs=1)
                    findings.append([[i.id, i.severity, i.title, i.detail, i.remediation] for i in found])
                else:
                    request = {"ask": "check_autorun", "env": variables, "hook_dirs": [str(hooks)],
                               "managed_hooks": managed, "scratch": str(home / "scratch")}
                    (answer,) = self.probe([request])
                    findings.append(answer)
        self.assertTrue(findings[0], "the fixture gives main findings to compare")
        self.assertEqual(findings[1], findings[0])
