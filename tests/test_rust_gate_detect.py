"""saw-domains' SAW Guard gate finds the same steps, grades them the same, and reads a remote repository with the
same requests as main's, for the same workflows and the same GitHub answers."""
import base64
import http.client
import io
import json
import shutil
import unittest
import urllib.error
from unittest import mock

from stayawake.bots.security.guard import detect
from tests.support.rust_probe import ProbeCase

SHA = "0123456789abcdef0123456789ABCDEF01234567"
TOKEN = "fixture-token-value"
API = "https://api.github.com"


def step(uses, with_block="", indent="      "):
    """One step using `uses`, with an optional `with:` block written under it."""
    return f"{indent}- uses: {uses}\n" + (f"{indent}  with:\n" + "".join(f"{indent}    {line}\n" for line in with_block.splitlines())
                                         if with_block else "")


def workflow(on="pull_request", jobs=None, top=""):
    """A workflow with a trigger, top-level lines and jobs given as `{id: body}`."""
    jobs = jobs if jobs is not None else {"scan": "    runs-on: ubuntu-latest\n    steps:\n" + step(f"Ndevu12/SAW_GUARD@{SHA}")}
    return f"on: {on}\n{top}jobs:\n" + "".join(f"  {job_id}:\n{body}" for job_id, body in jobs.items())


def job(uses=f"Ndevu12/SAW_GUARD@{SHA}", extra="", with_block="", steps=None):
    """A job body with extra lines and one SAW Guard step, or the given steps."""
    return f"    runs-on: ubuntu-latest\n{extra}    steps:\n" + (steps if steps is not None else step(uses, with_block))


REPORTING = "pr-comment: true\nupload-sarif: 'false'"
TEXTS = {
    "pinned-sha": workflow(jobs={"scan": job(with_block=REPORTING, extra="    permissions:\n      contents: read\n")}),
    "tag": workflow("push", {"scan": job(f"Ndevu12/SAW_GUARD@v1.2.3")}),
    "tag-unicode-digits": workflow("push", {"scan": job("Ndevu12/SAW_GUARD@v١.٢.٣")}),
    "branch": workflow("[push, pull_request]", {"scan": job("Ndevu12/SAW_GUARD@main")}),
    "major-tag": workflow(jobs={"scan": job("Ndevu12/SAW_GUARD@v1")}),
    "short-sha": workflow(jobs={"scan": job("Ndevu12/SAW_GUARD@0123456")}),
    "long-sha": workflow(jobs={"scan": job(f"Ndevu12/SAW_GUARD@{SHA}0")}),
    "other-case": workflow(jobs={"scan": job("ndevu12/saw_guard@V1.2.3")}),
    "comment-after": workflow(jobs={"scan": job(f"'Ndevu12/SAW_GUARD@{SHA}  # v1.2.3'")}) + "# trailing\n",
    "hash-in-ref": workflow(jobs={"scan": job("'Ndevu12/SAW_GUARD@abc#x'")}),
    "blank-around": workflow(jobs={"scan": job("\"\\u3000Ndevu12/SAW_GUARD@v1.0.0\\t\"")}),
    "subpath-action": workflow(jobs={"scan": job("Ndevu12/SAW_GUARD/sub@v1.0.0")}),
    "other-action": workflow(jobs={"scan": job("actions/checkout@v4")}),
    "reusable": workflow(jobs={"call": f"    uses: Ndevu12/SAW_GUARD/.github/workflows/scan.yml@{SHA}\n"}),
    "schedule-only": workflow("schedule", {"scan": job()}),
    "dispatch-list": workflow("[workflow_dispatch, issues]", {"scan": job()}),
    "target-event": workflow("{pull_request_target: {types: [opened]}}", {"scan": job()}),
    "on-missing": "jobs:\n  scan:\n    steps:\n" + step(f"Ndevu12/SAW_GUARD@{SHA}"),
    "on-quoted": "'on': push\njobs:\n  scan:\n    steps:\n" + step(f"Ndevu12/SAW_GUARD@{SHA}"),
    "on-null": "on:\ntrue: push\njobs:\n  scan:\n    steps:\n" + step(f"Ndevu12/SAW_GUARD@{SHA}"),
    "write-all": workflow("push", jobs={"scan": job(extra="    permissions: write-all\n")}),
    "write-all-top": workflow("push", top="permissions: ' Write-All '\n"),
    "contents-write": workflow(top="permissions:\n  contents: write\n"),
    "job-overrides-top": workflow(top="permissions: write-all\n", jobs={"scan": job(extra="    permissions: {}\n")}),
    "job-null-perms": workflow(top="permissions: write-all\n", jobs={"scan": job(extra="    permissions:\n")}),
    "read-all": workflow(top="permissions: read-all\n"),
    "perms-list": workflow(top="permissions: [contents]\n"),
    "inputs-unknown": workflow(jobs={"scan": job(with_block="fail-on: never\ncomment: true\n' Upload-SARIF ': yes\nTOKEN: x")}),
    "inputs-runtime": workflow(jobs={"scan": job(with_block="pr-comment: ${{ inputs.c }}\nfail-on: '${{ vars.f }}'\nversion: 1.2.3")}),
    "inputs-falsy": workflow(jobs={"scan": job(with_block="pr-comment: false\nupload-artifact: 0\nupload-sarif: 'on'\nfail-on: NEVER ")}),
    "inputs-nested": workflow(jobs={"scan": job(with_block="pr-comment: {a: '${{ x }}'}\nupload-sarif: [1]")}),
    "inputs-dup": workflow(jobs={"scan": job(with_block="pr-comment: true\nPR-COMMENT: false\n1: 2\nnull: x")}),
    "inputs-scalar": workflow(jobs={"scan": job(extra="") .replace("      - uses:", "      - with: text\n        uses:")}),
    "inputs-null": workflow(jobs={"scan": job(steps=f"      - uses: Ndevu12/SAW_GUARD@{SHA}\n        with:\n")}),
    "needs-chain": workflow(jobs={"a": job(steps="      - run: x\n"), "b": job(extra="    needs: a\n")}),
    "needs-conditional": workflow(jobs={"a": job(extra="    if: github.event_name == 'push'\n", steps="      - run: x\n"),
                                        "b": job(extra="    needs: [a]\n")}),
    "needs-always": workflow(jobs={"a": job(extra="    if: false\n", steps="      - run: x\n"),
                                   "b": job(extra="    needs: [a]\n    if: ${{ Always( ) }}\n")}),
    "needs-success": workflow(jobs={"a": job(steps="      - run: x\n"), "b": job(extra="    needs: [a]\n    if: \"${{success()}}\"\n")}),
    "needs-cycle": workflow(jobs={"a": job(extra="    needs: b\n"), "b": job(extra="    needs: a\n", steps="      - run: x\n")}),
    "needs-self": workflow(jobs={"a": job(extra="    needs: [a]\n")}),
    "needs-missing": workflow(jobs={"a": job(extra="    needs: [nope]\n")}),
    "needs-dict": workflow(jobs={"a": job(extra="    needs: {x: 1}\n")}),
    "needs-empty": workflow(jobs={"a": job(extra="    needs: []\n    if: 'false'\n")}),
    "needs-number": workflow(jobs={"1": job(steps="      - run: x\n"), "b": job(extra="    needs: [1]\n")}),
    "if-false-alone": workflow(jobs={"a": job(extra="    if: ${{ FALSE }}\n")}),
    "if-bool": workflow(jobs={"a": job(extra="    if: false\n")}),
    "several-jobs": workflow(jobs={"lint": job("actions/setup-node@v4"), "scan": job("Ndevu12/SAW_GUARD@v1.2.3", extra="    name: Worm scan\n"),
                                   "again": job(f"Ndevu12/SAW_GUARD@{SHA}", extra="    name: ''\n    permissions: {contents: write}\n")}),
    "two-steps": workflow(jobs={"scan": job(steps=step("Ndevu12/SAW_GUARD@main") + step(f"Ndevu12/SAW_GUARD@{SHA}", REPORTING)
                                            + "      - just text\n      - uses: null\n")}),
    "job-name-number": workflow(jobs={"scan": job(extra="    name: 123\n")}),
    "job-id-number": workflow(jobs={"7": job(), "true": job("Ndevu12/SAW_GUARD@v2.0.0")}),
    "steps-not-list": workflow(jobs={"scan": "    steps: {uses: x}\n", "other": "    - list\n"}),
    "jobs-list": "on: push\njobs: [a, b]\n",
    "anchors": ("on: push\nx-common: &perms\n  contents: write\nx-with: &with {pr-comment: true}\njobs:\n  scan:\n    permissions: *perms\n"
                f"    steps:\n      - &guard\n        uses: Ndevu12/SAW_GUARD@{SHA}  # pinned\n        with: *with\n  again:\n    steps: [*guard]\n"),
    "merge-key": ("on: push\nbase: &base\n  runs-on: ubuntu-latest\n  permissions: write-all\njobs:\n  scan:\n    <<: *base\n"
                  f"    steps:\n      - uses: Ndevu12/SAW_GUARD@{SHA}\n"),
    "flow-style": f"{{on: [push], jobs: {{scan: {{steps: [{{uses: 'Ndevu12/SAW_GUARD@{SHA}', with: {{fail-on: never}}}}]}}}}}}\n",
    "comments": f"# Ndevu12/SAW_GUARD@{SHA}\non: push # here\njobs:\n  scan:\n    steps:\n      # - uses: Ndevu12/SAW_GUARD@main\n      - run: saw scan .\n",
    "malformed": "on: [push\njobs:\n  scan:\n",
    "tab-indent": "on: push\njobs:\n\tscan: {}\n",
    "bad-alias": "on: push\njobs: *missing\n",
    "scalar-doc": "just text\n",
    "list-doc": "- on: push\n",
    "empty": "",
    "two-docs": "on: push\n---\njobs: {}\n",
    "deep": "on: push\njobs: " + "[" * 120 + "]" * 120 + "\n",
}

SETS = [{".github/workflows/w.yml": text} for text in TEXTS.values()] + [
    {".github/workflows/b.yml": TEXTS["pinned-sha"], ".github/workflows/a.yml": TEXTS["tag"]},
    {".github/workflows/a.yml": TEXTS["schedule-only"], ".github/workflows/b.yml": TEXTS["branch"]},
    {".github/workflows/a.yml": TEXTS["pinned-sha"], ".github/workflows/b.yml": TEXTS["write-all"],
     ".github/workflows/c.yml": TEXTS["inputs-unknown"]},
    {".github/workflows/z.yml": TEXTS["inputs-runtime"], ".github/workflows/y.yaml": TEXTS["pinned-sha"],
     ".github/workflows/x.yml": TEXTS["malformed"]},
    {".github/workflows/é.yml": TEXTS["tag"], ".github/workflows/e.yml": TEXTS["needs-cycle"], ".github/workflows/E.yml": TEXTS["inputs-dup"]},
    {},
]


def described(ref):
    config = detect.grade_config(ref)
    return {"ref": [ref.workflow, ref.job, ref.ref, ref.pin, repr(ref.inputs), repr(ref.job_permissions), ref.guards_changes],
            "config": [list(config.ignored_inputs), config.reports_nothing, config.standing_write, config.report_only,
                       list(config.unresolved), config.write_unstated, config.degraded, config.unknown, config.needs_rewriting]}


def contents(text=None, raw=None, wrap=False):
    """A contents-API file answer holding `text`, or `raw` bytes, base64-encoded as GitHub sends it."""
    data = raw if raw is not None else text.encode()
    encoded = base64.encodebytes(data).decode() if wrap else base64.b64encode(data).decode()
    return json.dumps({"type": "file", "encoding": "base64", "content": encoded})


def entry(name, path=None, kind="file"):
    return {"type": kind, "name": name, "path": path if path is not None else f".github/workflows/{name}"}


class FakeGitHub:
    """Serves fixture answers to main's urllib calls, refusing an address urllib's http.client would refuse."""

    def __init__(self, answers):
        self.answers, self.requests = answers, []

    def urlopen(self, request, timeout=None, context=None):
        url = request.full_url
        if any(ch <= " " or ch == "\x7f" for ch in url):
            raise http.client.InvalidURL("URL can't contain control characters")
        url.encode("ascii")
        headers = sorted([name.lower(), value] for name, value in request.header_items())
        self.requests.append([request.get_method(), url, headers, timeout])
        if url not in self.answers:
            raise urllib.error.URLError("unreachable")
        status, body, sent_headers = self.answers[url]
        body = bytes.fromhex(body)
        if not 200 <= status < 300:
            message = http.client.HTTPMessage()
            for name, value in sent_headers.items():
                message[name] = value
            raise urllib.error.HTTPError(url, status, "fixture", message, io.BytesIO(body))
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = body
        return response


def dir_url(slug):
    return f"{API}/repos/{slug}/contents/.github/workflows"


def file_url(slug, path):
    return f"{API}/repos/{slug}/contents/{path}"


def answer(status, body, headers=None):
    data = body if isinstance(body, bytes) else (json.dumps(body) if not isinstance(body, str) else body).encode()
    return [status, data.hex(), headers or {}]


def probe_cases():
    slug = "octo/repo"
    listing = [entry("a.yml"), entry("b.yaml"), entry("notes.txt"), entry("sub", kind="dir"), entry("c.yml", ".github/workflows/c.yml")]
    files = {file_url(slug, ".github/workflows/a.yml"): answer(200, contents(TEXTS["tag"])),
             file_url(slug, ".github/workflows/b.yaml"): answer(200, contents(TEXTS["pinned-sha"], wrap=True)),
             file_url(slug, ".github/workflows/c.yml"): answer(404, {"message": "Not Found"})}
    odd = [entry("x.yml", ".github/workflows/with space.yml"), entry("y.yml", ".github/workflows/é.yml"),
           {"type": "file", "name": "z.yml"}, {"type": "file", "name": 5, "path": "five.yml"}, "text", 3,
           entry("bad64.yml"), entry("notb64.yml"), entry("utf.yml"), entry("nonascii.yml"), entry("dup.yml", ".github/workflows/a.yml"),
           entry("A.YML"), {"type": "File", "name": "f.yml", "path": "f.yml"}]
    odd_files = {file_url(slug, ".github/workflows/bad64.yml"): answer(200, json.dumps({"encoding": "base64", "content": "abc"})),
                 file_url(slug, ".github/workflows/notb64.yml"): answer(200, json.dumps({"encoding": "utf-8", "content": "x"})),
                 file_url(slug, ".github/workflows/utf.yml"): answer(200, contents(raw=TEXTS["tag"].encode() + b"# \xff\xed\xa0\x80 \xe2\x82\n")),
                 file_url(slug, ".github/workflows/nonascii.yml"): answer(200, json.dumps({"encoding": "base64", "content": "é" + base64.b64encode(b"x").decode()})),
                 file_url(slug, ".github/workflows/a.yml"): answer(200, contents(TEXTS["write-all"])),
                 file_url(slug, "five.yml"): answer(200, contents(TEXTS["branch"])),
                 file_url(slug, "None"): answer(200, contents(TEXTS["major-tag"]))}
    rate = {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1"}
    cases = [
        (slug, TOKEN, {dir_url(slug): answer(200, listing), **files}),
        (slug, None, {dir_url(slug): answer(200, listing), **files}),
        (slug, "", {dir_url(slug): answer(200, odd), **odd_files}),
        (slug, TOKEN, {dir_url(slug): answer(404, {"message": "Not Found"})}),
        (slug, TOKEN, {dir_url(slug): answer(401, "")}),
        (slug, TOKEN, {dir_url(slug): answer(403, "{}")}),
        (slug, TOKEN, {dir_url(slug): answer(403, "{}", rate)}),
        (slug, TOKEN, {dir_url(slug): answer(403, "{}", {"x-ratelimit-remaining": "1"})}),
        (slug, TOKEN, {dir_url(slug): answer(500, "oops")}),
        (slug, TOKEN, {dir_url(slug): answer(304, "")}),
        (slug, TOKEN, {}),
        (slug, TOKEN, {dir_url(slug): answer(200, "not json")}),
        (slug, TOKEN, {dir_url(slug): answer(200, b"\xff[]")}),
        (slug, TOKEN, {dir_url(slug): answer(200, "\ufeff[]")}),
        (slug, TOKEN, {dir_url(slug): answer(200, "")}),
        (slug, TOKEN, {dir_url(slug): answer(204, "")}),
        (slug, TOKEN, {dir_url(slug): answer(200, json.loads(contents("x")))}),
        (slug, TOKEN, {dir_url(slug): answer(200, [])}),
        ("a/b/c", TOKEN, {dir_url("a/b/c"): answer(200, [entry("a.yml")]),
                          file_url("a/b/c", ".github/workflows/a.yml"): answer(200, contents(TEXTS["tag"]))}),
        ("oc to/repo", TOKEN, {dir_url("oc to/repo"): answer(200, [])}),
        ("océ/repo", TOKEN, {dir_url("océ/repo"): answer(200, [])}),
        ("octo", TOKEN, {}), ("", TOKEN, {}), ("/repo", TOKEN, {dir_url("/repo"): answer(200, [])}),
        ("octo/", TOKEN, {dir_url("octo/"): answer(404, "")}),
    ]
    return [{"ask": "probe", "slug": s, "token": t, "answers": a} for s, t, a in cases]


# Files whose names main puts in the address as they are, which no request can carry.
ASKED_BY_THE_RUST_ALONE = [file_url("octo/repo", f".github/workflows/{name}.yml") for name in ("with%20space", "%C3%A9")]


def main_probe(case):
    fake = FakeGitHub(case["answers"])
    with mock.patch("urllib.request.urlopen", fake.urlopen):
        found = detect.probe_remote_gate(case["slug"], case["token"])
    return {"gate": None if found.ref is None else described(found.ref), "cause": found.cause, "requests": fake.requests}


@unittest.skipUnless(shutil.which("cargo"), "needs cargo")
class GateDetectionMatchesMain(ProbeCase):
    package = "saw-domains"
    example = "gate_detect_probe"

    def test_workflows_yield_the_refs_and_grades_main_finds(self):
        answers = self.probe([{"ask": "refs", "workflows": workflows} for workflows in SETS])
        for workflows, answer in zip(SETS, answers):
            picked = detect.find_saw_guard(workflows)
            expected = {"refs": [described(ref) for ref in detect.find_saw_guard_refs(workflows)],
                        "picked": None if picked is None else described(picked)}
            with self.subTest(workflows=sorted(workflows.values())[:1]):
                self.assertEqual(answer, expected)

    def test_a_remote_probe_asks_github_and_answers_as_main_does(self):
        cases = probe_cases()
        for case, answer in zip(cases, self.probe(cases)):
            with self.subTest(slug=case["slug"], token=case["token"], answers=sorted(case["answers"])):
                expected = main_probe(case)
                if case["answers"].get(dir_url(case["slug"]), [None])[:2] in ([200, ""], [204, ""]):
                    self.assertEqual(expected["cause"], None)
                    expected["cause"] = "http_error"
                answer["requests"] = [request for request in answer["requests"] if request[1] not in ASKED_BY_THE_RUST_ALONE]
                self.assertEqual(answer, expected)

    def test_a_date_main_cannot_build_passes_the_workflow_over(self):
        text = workflow(jobs={"scan": job(with_block="version: 2024-02-30")})
        with self.assertRaises(ValueError):
            detect.find_saw_guard_refs({"w.yml": text})
        self.assertEqual(self.probe([{"ask": "refs", "workflows": {"w.yml": text}}]), [{"refs": [], "picked": None}])


    def test_a_chain_of_waiting_jobs_main_cannot_follow_is_answered(self):
        jobs = {"j0": job(steps="      - run: x\n")}
        jobs.update({f"j{index}": job(extra=f"    needs: j{index - 1}\n", steps="      - run: x\n") for index in range(1, 1001)})
        jobs["scan"] = job(extra="    needs: j1000\n")
        text = workflow("push", jobs)
        with self.assertRaises(RecursionError):
            detect.find_saw_guard_refs({"w.yml": text})
        self.assertTrue(self.probe([{"ask": "refs", "workflows": {"w.yml": text}}])[0]["refs"][0]["ref"][6])

if __name__ == "__main__":
    unittest.main()
