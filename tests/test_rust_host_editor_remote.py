"""saw-domains' editor and branch-protection checks answer as main's do, for the same settings files and the
same GitHub answers."""
import base64
import http.client
import io
import json
import os
import shutil
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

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
        status, body, *sent_headers = self.answers[url]
        if not 200 <= status < 300:
            message = http.client.HTTPMessage()
            for name, value in (sent_headers[0] if sent_headers else {}).items():
                message[name] = value
            raise urllib.error.HTTPError(url, status, "fixture", message, io.BytesIO(body.encode()))
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = body.encode()
        return response


def protection_url(owner_repo, quoted_branch):
    return f"{API}/repos/{owner_repo}/branches/{quoted_branch}/protection"


def rules_url(owner_repo, quoted_branch, page=1):
    return f"{API}/repos/{owner_repo}/rules/branches/{quoted_branch}?per_page=100&page={page}"


def wire(text):
    """Write a path's text as JSON can carry it: text holding a lone surrogate as its code points."""
    return {"points": [ord(ch) for ch in text]} if any(0xD800 <= ord(ch) < 0xE000 for ch in text) else text


def workflows_url(owner_repo):
    return f"{API}/repos/{owner_repo}/contents/.github/workflows"


def workflows(owner_repo, files):
    """The contents-API answers for a workflow folder holding `files`, each path's text or a status."""
    entries = [{"name": path.rsplit("/", 1)[-1], "path": path, "type": "file"} for path in files]
    entries.append({"name": "notes", "path": ".github/workflows/notes", "type": "dir"})
    answers = {workflows_url(owner_repo): [200, json.dumps(entries)]}
    for path, text in files.items():
        if isinstance(text, int):
            answers[f"{API}/repos/{owner_repo}/contents/{path}"] = [text, ""]
            continue
        encoded = json.dumps({"type": "file", "encoding": "base64", "content": base64.b64encode(text.encode()).decode()})
        answers[f"{API}/repos/{owner_repo}/contents/{path}"] = [200, encoded]
    return answers


def gate_workflow(job_key, name=""):
    named = f"    name: {name}\n" if name else ""
    return f"on: pull_request\njobs:\n  {job_key}:\n{named}    steps:\n      - uses: Ndevu12/SAW_GUARD@v1.2.3\n"


def remote_cases():
    classic = '{"required_status_checks": {"contexts": ["guard"], "checks": [{"context": "SAW Guard / scan"}]}}'
    gate = workflows("octo/repo", {".github/workflows/saw.yml": gate_workflow("guard"), ".github/workflows/x.yml": 500})
    other_gate = workflows("octo/repo", {".github/workflows/saw.yaml": gate_workflow("scan", "scan job"),
                                         ".github/workflows/plain.yml": "on: push\njobs:\n  a:\n    steps: [{run: x}]\n"})
    none = {workflows_url("octo/repo"): [404, '{"message": "Not Found"}']}
    no_workflow = workflows("octo/repo", {".github/workflows/plain.yml": "on: push\njobs:\n  a:\n    steps: [{run: x}]\n"})
    forbidden = {workflows_url("octo/repo"): [403, "{}"]}
    rate_limited = {workflows_url("octo/repo"): [403, "{}", {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "0"}]}
    unauthorized = {workflows_url("octo/repo"): [401, "{}"]}
    server_error = {workflows_url("octo/repo"): [500, "{}"]}
    unreachable = {}
    full_page = json.dumps([{"type": "deletion"}] * 100)
    protected = {protection_url("octo/repo", "main"): [200, "{}"]}
    cases = [
        ("octo/repo", TOKEN, "main", {}),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [404, "{}"],
                                      rules_url("octo/repo", "main"): [200, "[]"]}),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [200, classic], **gate}),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [200, classic], **other_gate}),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [200, '{"x": 1}'], **none}),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [200, classic], **none}),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [200, classic], **no_workflow}),
        ("octo/repo", TOKEN, "main", {**protected, **no_workflow}),
        ("octo/repo", TOKEN, "main", {**protected, **forbidden}),
        ("octo/repo", TOKEN, "main", {**protected, **rate_limited}),
        ("octo/repo", TOKEN, "main", {**protected, **unauthorized}),
        ("octo/repo", TOKEN, "main", {**protected, **server_error}),
        ("octo/repo", TOKEN, "main", {**protected, **unreachable}),
        ("octo/repo", TOKEN, "main", {**protected, workflows_url("octo/repo"): [200, '{"type": "file"}']}),
        ("octo/repo", TOKEN, "release/1 é", {rules_url("octo/repo", "release/1%20%C3%A9"): [200, '[{"type": "x"}]'], **gate}),
        ("octo/repo", TOKEN, "main", {**{rules_url("octo/repo", "main", page): [200, full_page] for page in range(1, 11)}, **none}),
        ("octo/repo", TOKEN, "main", {rules_url("octo/repo", "main", 1): [200, full_page],
                                      rules_url("octo/repo", "main", 2): [200, '[{"type": "x"}]'], **none}),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [200, ""],
                                      rules_url("octo/repo", "main"): [204, ""], **none}),
        ("octo/repo", TOKEN, "main", {protection_url("octo/repo", "main"): [200, "\ufeff{}"], **none}),
        ("oc to/repo", TOKEN, "main", {protection_url("oc to/repo", "main"): [200, "{}"]}),
        ("océ/repo", TOKEN, "main", {protection_url("océ/repo", "main"): [200, "{}"]}),
        ("a/b/c", TOKEN, "main", {protection_url("a/b/c", "main"): [200, "{}"],
                                  **workflows("a/b/c", {".github/workflows/saw.yml": gate_workflow("guard")})}),
        ("octo", TOKEN, "main", {}), ("/repo", TOKEN, "main", {}), ("octo/", TOKEN, "main", {}),
        ("octo/repo", None, "main", {}), ("octo/repo", "", "main", {}),
        (None, TOKEN, "main", {}), ("", TOKEN, "main", {}),
    ]
    absent = {address("octo/repo", "main"): [404, "{}"] for address in (protection_url, rules_url)}
    return [{"ask": "remote", "slug": slug, "token": token, "branch": branch, "answers": answered}
            for slug, token, branch, answers in cases for answered in (answers, {**absent, **answers})]


def answered(case, address):
    """What GitHub's answer at an address holds: its JSON, `{}` where there is nothing, and None where it cannot be used."""
    status, body, *_ = case["answers"].get(address, [None, ""])
    if status == 404:
        return {}
    try:
        return json.loads(body) if status == 200 else None
    except ValueError:
        return None


def protection_unread(case) -> bool:
    """Whether GitHub's answers leave the branch's protection or its rules unknown, which main takes for none."""
    if not (case["slug"] and case["token"]):
        return False
    if answered(case, protection_url(case["slug"], case["branch"])) is None:
        return True
    for page in range(1, 11):
        rules = answered(case, rules_url(case["slug"], case["branch"], page))
        if rules is None or len(rules) < 100:
            return rules is None
    return True


def main_remote(case):
    fake = FakeGitHub(case["answers"])
    with mock.patch("urllib.request.urlopen", fake.urlopen):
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

    @unittest.skipUnless(os.name == "posix", "names a file by bytes that are not UTF-8")
    def test_settings_paths_that_are_not_utf8_are_named_as_main_names_them(self):
        readable = self.work / os.fsdecode(b"ok\xff.json")
        readable.write_bytes(b'{"task.allowAutomaticTasks": "on"}')
        missing = self.work / os.fsdecode(b"gone\xe2\x82.json")
        listed = self.work / os.fsdecode(b"listed\xed\xa0\x80")
        found = editors.Found([editors.Editor("Odd", readable), editors.Editor("Gone", missing)], [listed], [])
        expected = [issue.to_dict() for issue in editor.check_editors(find=lambda: found)]
        self.assertIn("\udce2\udc82", expected[-1]["detail"])
        request = {"ask": "check", "editors": [["Odd", wire(str(readable))], ["Gone", wire(str(missing))]],
                   "unreadable": [wire(str(listed))], "not_modelled": []}
        self.assertEqual(self.probe([request]), [expected])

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
            with self.subTest(slug=case["slug"], branch=case["branch"], answers=sorted(case["answers"])):
                if answer["issues"] != expected["issues"]:
                    self.assertTrue(protection_unread(case), (answer["issues"], expected["issues"]))
                    self.assertEqual([issue["id"] for issue in answer["issues"]], ["saw-guard-requirement-unchecked"])
                    self.assertIn(f"The branch protection of {case['slug']}@{case['branch']} could not be read", answer["issues"][0]["detail"])
                self.assertEqual([[url, sorted(headers)] for url, headers in answer["requests"]], expected["requests"])


if __name__ == "__main__":
    unittest.main()
