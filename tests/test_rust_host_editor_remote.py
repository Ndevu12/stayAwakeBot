"""saw-domains' editor and branch-protection checks answer as main's do, for the same settings files and the
same GitHub answers."""
import http.client
import io
import json
import os
import shutil
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from stayawake.bots.security.guard.detect import GateProbe, SawGuardRef
from stayawake.bots.security.hygiene import editor, editors, remote
from stayawake.lib import github_branch_protection
from tests.support.rust_probe import ProbeCase

TOKEN = "fixture-token-value"
API = "https://api.github.com"

HARDENED = ('{"task.allowAutomaticTasks": "off", "security.workspace.trust.enabled": true,\n'
            ' "security.workspace.trust.startupPrompt": "always", "security.workspace.trust.emptyWindow": false}')

SETTINGS_TEXTS = [
    "", "{}", HARDENED, "not json at all",
    '{"task.allowAutomaticTasks": "on", "security.workspace.trust.enabled": false}',
    '{"task.allowAutomaticTasks" :\t"off ", "security.workspace.trust.untrustedFiles": "open"}',
    '{"task.allowAutomaticTasks": ""}',
    '{"chat.tools.terminal.autoApprove": true}',
    '{"chat.tools.terminal.autoApprove": trueish}',
    '{"chat.tools.terminal.autoApprove": {"/.*/": true}}',
    '{"chat.tools.terminal.autoApprove": {"/^/": {"approve": true}}}',
    '{"chat.tools.terminal.autoApprove": {"/^.+$/": false, "/x.*/": true, "//": true}}',
    '{"chat.tools.terminal.autoApprove": {"npx": {"approve": true}, "ls {": true, "curl -s": true, "rm": false}}',
    '{"chat.tools.terminal.autoApprove": {"git status": true, "git status": true, "Docker run": {"x": 1, "approve": true}}}',
    '{"chat.tools.terminal.autoApprove": {"echo \\"}\\"": true, "sudo": true}, "after": {"bash": true}}',
    '{"chat.tools.terminal.autoApprove": {"unclosed": true',
    '{"chat.tools.terminal.autoApprove": ["rm"]}',
    '{"chat.tools.terminal.autoApprove": {"nested": {"deeper": {"approve": true}}, "make": true}}',
    '{"chat.tools.terminal.autoApprove":{}}  "chat.tools.terminal.autoApprove": true',
    '{"chat.tools.terminal.autoApprove": {"écho": true, "python3 -c": true}}',
    '{"security.workspace.trust.startupPrompt": "always ", "security.workspace.trust.emptyWindow": falsey}',
    '{"security.workspace.trust.startupPrompt": "always", "security.workspace.trust.emptyWindow": false}',
]

CLASSIC = [
    None, "{}", "[]", "null", '"text"', '{"required_status_checks": null}',
    '{"required_status_checks": {"contexts": ["SAW Guard / scan", 3, null], "checks": [{"context": "worm"}, {"x": 1}, "c"]}}',
    '{"required_status_checks": {"contexts": "build"}}', '{"required_status_checks": []}',
    '{"required_status_checks": {"checks": {"context": "x"}}}', '{"url": "x"}',
    '{"required_status_checks": {"contexts": ["a"], "contexts": ["b"]}}',
]
RULES = [
    None, "[]", "{}", '[{"type": "deletion"}]', '[1, {"no": "type"}, {"type": 3}]',
    '[{"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "saw-guard"}]}}]',
    '[{"type": "required_status_checks", "parameters": {"required_status_checks": "x"}}]',
    '[{"type": "required_status_checks", "parameters": []}, {"type": "pull_request"}]',
    '[{"type": "Required_Status_Checks", "parameters": {"required_status_checks": [{"context": "q"}]}}]',
]


class FakeGitHub:
    """Serves fixture answers to main's urllib calls, refusing an address urllib's http.client would refuse."""

    def __init__(self, answers):
        self.answers, self.requests = answers, []

    def urlopen(self, request, timeout=None, context=None):
        url = request.full_url
        if any(ch <= " " or ch == "\x7f" for ch in url):
            raise http.client.InvalidURL("URL can't contain control characters")
        url.encode("ascii")
        self.requests.append([url, sorted([name.lower(), value] for name, value in request.header_items())])
        if url not in self.answers:
            raise urllib.error.URLError("unreachable")
        status, body = self.answers[url]
        if not 200 <= status < 300:
            raise urllib.error.HTTPError(url, status, "fixture", http.client.HTTPMessage(), io.BytesIO(body.encode()))
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = body.encode()
        return response


def protection_url(owner_repo, quoted_branch):
    return f"{API}/repos/{owner_repo}/branches/{quoted_branch}/protection"


def rules_url(owner_repo, quoted_branch, page=1):
    return f"{API}/repos/{owner_repo}/rules/branches/{quoted_branch}?per_page=100&page={page}"


def remote_cases():
    classic = '{"required_status_checks": {"contexts": ["guard"], "checks": [{"context": "SAW Guard / scan"}]}}'
    gate = {"gate": [".github/workflows/saw.yml", "guard"], "cause": None}
    other_gate = {"gate": [".github/workflows/saw.yml", "scan job"], "cause": None}
    none, unread = {"gate": None, "cause": None}, {"gate": None, "cause": "forbidden"}
    full_page = json.dumps([{"type": "deletion"}] * 100)
    cases = [
        ("octo/repo", TOKEN, "main", {}, none),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [404, "{}"],
                                      rules_url("octo/repo", "main"): [200, "[]"]}, none),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [200, classic]}, gate),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [200, classic]}, other_gate),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [200, '{"x": 1}']}, none),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [200, classic]}, none),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [200, "{}"]}, unread),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [200, "{}"]},
         {"gate": None, "cause": "rate_limited"}),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [200, "{}"]},
         {"gate": None, "cause": "weird"}),
        ("octo/repo", TOKEN, "release/1 é", {rules_url("octo/repo", "release/1%20%C3%A9"): [200, '[{"type": "x"}]']}, gate),
        ("octo/repo", TOKEN, "main", {rules_url("octo/repo", "main", page): [200, full_page] for page in range(1, 11)}, none),
        ("octo/repo", TOKEN, "main", {rules_url("octo/repo", "main", 1): [200, full_page],
                                      rules_url("octo/repo", "main", 2): [200, '[{"type": "x"}]']}, none),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [200, ""],
                                      rules_url("octo/repo", "main"): [204, ""]}, none),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [200, "﻿{}"]}, none),
        ("oc to/repo", TOKEN, "main", {protection_url("oc to/repo", "main"): [200, "{}"]}, none),
        ("océ/repo", TOKEN, "main", {protection_url("océ/repo", "main"): [200, "{}"]}, none),
        ("a/b/c", TOKEN, "main", {protection_url("a/b/c", "main"): [200, "{}"]}, gate),
        ("octo", TOKEN, "main", {}, none), ("/repo", TOKEN, "main", {}, none), ("octo/", TOKEN, "main", {}, none),
        ("octo/repo", None, "main", {}, none), ("octo/repo", "", "main", {}, none),
        (None, TOKEN, "main", {}, none), ("", TOKEN, "main", {}, none),
    ]
    return [{"ask": "remote", "slug": slug, "token": token, "branch": branch, "answers": answers, "probe": probe}
            for slug, token, branch, answers, probe in cases]


def main_remote(case):
    fake = FakeGitHub(case["answers"])
    probe = case["probe"]
    ref = None if probe["gate"] is None else SawGuardRef(workflow=probe["gate"][0], job=probe["gate"][1], ref="v1", pin="tag")
    with mock.patch("urllib.request.urlopen", fake.urlopen), \
            mock.patch("stayawake.bots.security.guard.probe_remote_gate", return_value=GateProbe(ref=ref, cause=probe["cause"])):
        issues = remote.check_branch_protection(case["slug"], case["token"], case["branch"])
    return {"issues": [issue.to_dict() for issue in issues], "requests": fake.requests}


@unittest.skipUnless(shutil.which("cargo"), "needs cargo")
class EditorAndRemoteMatchMain(ProbeCase):
    package = "saw-domains"
    example = "host_editor_remote_probe"

    def test_settings_texts_are_graded_as_main_grades_them(self):
        requests = [{"ask": "grade", "text": text, "name": name} for text in SETTINGS_TEXTS for name in ("VS Code", "")]
        expected = [{"issues": [issue.to_dict() for issue in editor.grade_settings(r["text"], r["name"], Path("x"))],
                     "helpers": [editor.blanket_autoapprove(r["text"]), editor.catchall_autoapprove_entries(r["text"]),
                                 editor.approved_autoapprove_keys(r["text"]), editor.risky_autoapprove_entries(r["text"])]}
                    for r in requests]
        self.assertEqual(self.probe(requests), expected)

    def test_settings_files_on_disk_are_read_as_main_reads_them(self):
        files = {"plain.json": HARDENED.encode(), "crlf.json": b'{"task.allowAutomaticTasks": "o\r\nff"}',
                 "bad-utf8.json": b'{"task.allowAutomaticTasks": "o\xff\xfeff"}', "bom.json": b"\xef\xbb\xbf" + HARDENED.encode()}
        paths = {name: self.work / name for name in files}
        for name, data in files.items():
            paths[name].write_bytes(data)
        (self.work / "folder.json").mkdir()
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.work / "pipe.json")
        named = [(name, str(self.work / name)) for name in (*files, "folder.json", "pipe.json", "missing.json")]
        cases = [(named, [], []), (named[:1], [str(self.work / "listed")], ["Zed"]), ([], [], []), ([], [], ["Zed", "Helix"])]
        requests = [{"ask": "check", "editors": e, "unreadable": u, "not_modelled": n} for e, u, n in cases]
        expected = []
        for e, u, n in cases:
            found = editors.Found([editors.Editor(name, Path(path)) for name, path in e], [Path(p) for p in u], list(n))
            expected.append([issue.to_dict() for issue in editor.check_editors(find=lambda found=found: found)])
        self.assertEqual(self.probe(requests), expected)

    def test_branch_protection_is_graded_as_main_grades_it(self):
        requests = [{"ask": "protection", "classic": c, "rules": r} for c in CLASSIC for r in RULES]
        expected = []
        for r in requests:
            graded = github_branch_protection.from_settings(
                None if r["classic"] is None else json.loads(r["classic"]), None if r["rules"] is None else json.loads(r["rules"]))
            expected.append([graded.by_classic, graded.by_ruleset, sorted(graded.required_checks), graded.held_by,
                             graded.settings_named])
        self.assertEqual(self.probe(requests), expected)

    def test_the_check_asks_github_and_answers_as_main_does(self):
        cases = remote_cases()
        answers = self.probe(cases)
        for case, answer in zip(cases, answers):
            expected = main_remote(case)
            with self.subTest(slug=case["slug"], branch=case["branch"], probe=case["probe"]):
                self.assertEqual(answer["issues"], expected["issues"])
                self.assertEqual([[url, sorted(headers)] for url, headers in answer["requests"]], expected["requests"])


if __name__ == "__main__":
    unittest.main()
