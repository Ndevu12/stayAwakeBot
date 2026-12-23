"""Runs `saw guard setup` on main and on the Rust build from the same repositories, GitHub's API answered from
one script and its git served from this machine, and gives what each said, asked, wrote and pushed."""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import urllib.error
from pathlib import Path
from unittest import mock

from stayawake.cli import dispatch
from stayawake.lib import auth
from stayawake.lib.git import auth as git_transports
from tests.support.gitrepo import GitSandbox
from tests.support.isolation import environment_for
from tests.support.rust_probe import built_example
from tests.support.scan_report_runs import CASE_VARIABLES, environment
from stayawake.bots.security.guard import provision
from tests.test_rust_guard_check_drift import API, GATES, OLD_SHA, acting_with, comparable, with_the_kits_icon

LATEST_SHA, NEWER_SCANNER = "a" * 40, "0.21.0"
RELEASE = f"{API}/repos/Ndevu12/SAW_GUARD"
RELEASES = {
    f"GET {RELEASE}/releases/latest": {"status": 200, "body": json.dumps({"tag_name": "v1.4.0"})},
    f"GET {RELEASE}/commits/tags/v1.4.0": {"status": 200, "body": json.dumps({"sha": LATEST_SHA})},
    f"GET {RELEASE}/commits/refs/tags/v1.4.0": {"status": 200, "body": json.dumps({"sha": LATEST_SHA})},
    f"GET {API}/repos/Ndevu12/stayAwakeBot/releases/latest": {"status": 200, "body": json.dumps({"tag_name": f"v{NEWER_SCANNER}"})},
    **{f"GET {RELEASE}/contents/locks?ref={commit}": {"status": 200, "body": json.dumps([{"name": f"stayawakebot-{NEWER_SCANNER}.txt"}])}
       for commit in (LATEST_SHA, OLD_SHA)},
}
# What each side reads to learn which saw a gate gets: main the newest release, the rebuild the locks of the SAW Guard release.
SCANNER_READS = (f"{API}/repos/Ndevu12/stayAwakeBot/releases/latest", f"{RELEASE}/contents/locks?ref=")
# The sample gates, none naming an input a SAW Guard release decides itself or a setting the rebuild keeps.
OPEN_GATES = {name: re.sub(r"(?m)^ +(version|fail-on): .*\n", "", text).replace("pr-comment: ", "upload-artifact: ") for name, text in GATES.items()}
# The saw version line of a proposal, which only the rebuild writes when the version stays.
SAW_VERSION_LINE = re.compile(r"- \*\*saw version:\*\* `[^`→]*`, the one this SAW Guard release installs\n")
MAINS_REPIN = provision._repin
# Main's word for a gate whose pin it moved, where the rebuild says what is still wrong with the gate.
CALLED_REPLACED = re.compile(r"(\(repin · pinned @\w+…\)\n *)Replaced because the gate")
SIGN_IN_READS = (f"{API}/user", f"{API}/rate_limit")
BRANCH = "security/guard-setup"
# Serves git for GitHub addresses: HTTPS ones reach the host `over-https`, SSH ones `over-ssh`. It refuses every
# push to `acme/locked`, and a push over HTTPS in the words the served folder's `https-refusal` holds.
STAND_IN_SSH = "\n".join((
    "#!/bin/sh",
    r"command=${2%% *}; path=${2#* }; path=${path#\'}; path=${path%\'}",
    'if [ "$command" = git-receive-pack ]; then',
    '  case "$path" in /acme/locked.git) echo "ERROR: Permission to acme/locked.git denied to someone." >&2; exit 1 ;; esac',
    '  if [ "$1" = over-https ] && [ -f SERVED/https-refusal ]; then cat SERVED/https-refusal >&2; exit 1; fi',
    "fi",
    'exec git "${command#git-}" "SERVED$path"',
    ""))


class _Answer(io.BytesIO):
    """A successful answer main's adapters read, with its headers."""

    def __init__(self, body: bytes, headers: dict):
        super().__init__(body)
        self.headers = headers


class Scripted:
    """Stands in for `urllib.request.urlopen`: keeps each request and answers it by its method and address."""

    def __init__(self, answers: dict):
        self.answers, self.requests = answers, []

    def __call__(self, request, timeout=None, context=None):
        body = request.data.decode("utf-8") if request.data is not None else None
        self.requests.append({"method": request.get_method(), "url": request.full_url, "headers": request.header_items(), "body": body})
        answer = self.answers.get(f"{request.get_method()} {request.full_url}", {"status": 404, "body": ""})
        if 200 <= answer["status"] < 300:
            return _Answer(answer["body"].encode(), answer.get("headers", {}))
        raise urllib.error.HTTPError(request.full_url, answer["status"], "refused", {}, io.BytesIO(answer["body"].encode()))


def without_the_saw_version(body: str) -> str:
    """A request's JSON body with the saw version line taken out of the pull request it proposes."""
    sent = json.loads(body)
    return json.dumps({**sent, "body": SAW_VERSION_LINE.sub("", sent["body"])}) if isinstance(sent, dict) and sent.get("body") else body


def asked(requests: list) -> dict:
    """The sign-in reads in a set, main asking `/user` again for the account's name, and every other request in
    order: its method, path, parsed body and sign-in. The release lookup goes by the path main
    sends: the rebuild asks for the tag by its full name, which GitHub answers for every tag.
    The reads of `SCANNER_READS` are left out."""
    sent = [(r["method"], r["url"].replace("/commits/refs/tags/", "/commits/tags/"), json.loads(r["body"]) if r["body"] else None,
             dict(r["headers"]).get("authorization")) for r in comparable(requests) if not r["url"].startswith(SCANNER_READS)]
    return {"sign_in": sorted({request[1] for request in sent if request[1] in SIGN_IN_READS}),
            "in_order": [list(request) for request in sent if request[1] not in SIGN_IN_READS]}


class GuardSetupSides(GitSandbox):
    """Holds the repositories under `work`, what GitHub serves under `served`, and runs both sides on them."""

    PROTOCOLS = "file:ssh"
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.probe = built_example("saw-cli", "guard_probe")

    def setUp(self):
        super().setUp()
        self.home, self.work, self.served = (self.owned(self.root / name) for name in ("home", "work", "served"))
        for folder in (self.home, self.work, self.served):
            folder.mkdir()
        ssh = self.owned(self.root / "stand-in-ssh")
        ssh.write_text(STAND_IN_SSH.replace("SERVED", str(self.served)))
        ssh.chmod(0o755)
        self.settings = self.home / ".gitconfig"
        self.settings.write_text(
            "[url \"ssh://over-https/\"]\n\tinsteadOf = https://github.com/\n\tinsteadOf = https://x-access-token@github.com/\n"
            "[url \"ssh://over-ssh/\"]\n\tinsteadOf = git@github.com:\n[ssh]\n\tvariant = simple\n")
        self.variables = environment({**environment_for(self.home), "TMPDIR": str(self.root), "GITHUB_TOKEN": "", "GITHUB_REPOSITORY": "",
                                      "GIT_CONFIG_GLOBAL": str(self.settings), "GIT_SSH_COMMAND": str(ssh),
                                      "HTTPS_PROXY": "http://127.0.0.1:9"}, {})

    def repository(self, name: str, files: dict, origin: str | None = None, branches=(), **config) -> Path:
        """A repository under `work` holding files on `main` and on each named branch, and a bare copy of it
        served for the GitHub repository its origin names."""
        repo = self.new_repo(f"work/{name}", **config)
        for path, content in {"README.md": "readme\n", **files}.items():
            self.write(repo, path, content)
        self.commit(repo, "init")
        for branch in branches:
            self.git(repo, "branch", branch)
        if origin:
            slug = origin.removesuffix(".git").replace(":", "/").split("/")[-2:]
            self.git(repo, "clone", "-q", "--bare", str(repo), str(self.owned(self.served / slug[0] / f"{slug[1]}.git")))
            self.git(repo, "remote", "add", "origin", origin)
        return repo

    def gate_the_rebuild_writes(self, pin, default_branch="main", scanner=None, *, push_branches=()) -> str:
        """The gate the rebuild writes for a pin and branches, in place of main's own."""
        repo = self.root / "a-new-gate"
        if not repo.exists():
            self.owned(repo)
            (repo / ".git").mkdir(parents=True)
            self.rusts([str(repo), "-b", "main"], self.root, self.variables, RELEASES, None, None, {})
        text = (repo / provision.SAW_GUARD_FILE).read_text()
        return text.replace(LATEST_SHA, pin.sha).replace("branches: [main]", f"branches: [{', '.join(push_branches or (default_branch,))}]")

    def repinned(self, text, pin) -> str:
        """The gate moved to a pin, with the commit its `pin-drift` job reads the locks at."""
        return re.sub(r"SAW_GUARD_COMMIT: \S+", f"SAW_GUARD_COMMIT: {pin.sha}", MAINS_REPIN(text, pin))

    def mains(self, argv, folder, variables, answers, token, source, acting) -> dict:
        scripted, out, err, here = Scripted(answers), io.StringIO(), io.StringIO(), os.getcwd()
        git_transports._transport.clear()

        def resolved(*_, repo_slug=None, **__):
            return (acting.get(repo_slug, token), source) if token else (None, None)

        os.chdir(folder)
        try:
            with mock.patch.dict(os.environ, variables, clear=True), mock.patch("urllib.request.urlopen", scripted), \
                    mock.patch.object(provision, "render_workflow", self.gate_the_rebuild_writes), \
                    mock.patch.object(provision, "_repin", self.repinned), \
                    mock.patch.object(auth, "resolve_token", resolved), mock.patch.object(auth, "act_token", acting_with(acting)), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = dispatch.main(["guard", "setup", *argv])
        finally:
            os.chdir(here)
        said = CALLED_REPLACED.sub(r"\1Still worth your attention: the gate", out.getvalue())
        return {"stdout": with_the_kits_icon(said), "stderr": with_the_kits_icon(err.getvalue()), "status": status,
                "requests": asked(scripted.requests)}

    def rusts(self, argv, folder, variables, answers, token, source, acting) -> dict:
        request = {"argv": ["guard", "setup", *argv], "answers": answers, "token": token, "source": source, "acting": acting}
        done = subprocess.run([str(self.probe)], input=json.dumps(request).encode(), capture_output=True, cwd=folder, check=True,
                              env={name: value for name, value in os.environ.items() if name not in CASE_VARIABLES} | variables)
        answer = json.loads(done.stdout)
        said = {name: bytes.fromhex(answer[name]).decode("utf-8", "surrogateescape") for name in ("stdout", "stderr")}
        self.sent_by_rust = [request["url"] for request in answer["requests"]]
        return {"stdout": said["stdout"], "stderr": done.stderr.decode() + said["stderr"], "status": answer["status"], "requests": asked([{**sent, "body": sent["body"] and without_the_saw_version(sent["body"])} for sent in answer["requests"]])}

    def guard_branch(self, repo: str) -> str:
        """A repository's guard branch as its author, committer, message, tree and parents, and its other branches' commits."""
        shown = subprocess.run(["git", "log", "-1", "--format=%an <%ae>%n%cn <%ce>%n%B%n%T %P", BRANCH, "--"], cwd=repo, capture_output=True, text=True)
        others = subprocess.run(["git", "for-each-ref", "--format=%(refname) %(objectname)"], cwd=repo, capture_output=True, text=True)
        return shown.stdout + "".join(line + "\n" for line in others.stdout.splitlines() if BRANCH not in line) * bool(shown.stdout)

    def left_behind(self) -> dict:
        """Every file outside git's own folders, and each repository's guard branch."""
        files, branches = {}, {}
        for top in (self.work, self.served):
            for folder, names, listed in os.walk(top):
                if ".git" in names or folder.endswith(".git"):
                    branches[os.path.relpath(folder, self.root)] = self.guard_branch(folder)
                if folder.endswith(".git"):
                    names.clear()
                    continue
                names[:] = [name for name in names if name != ".git"]
                for name in listed:
                    path = os.path.join(folder, name)
                    text = os.readlink(path) if os.path.islink(path) else open(path, "rb").read().decode("utf-8", "surrogateescape")
                    files[os.path.relpath(path, self.root)] = re.sub(r"(?m)^(From [0-9a-f]{40} .*|Date: .*)$", "", text) if name.endswith(".patch") else text
        return {"files": files, "branches": branches}

    def put_back(self, kept: Path) -> None:
        """Replace the repositories and what GitHub serves with a copy kept of them."""
        for name in ("work", "served"):
            shutil.rmtree(self.root / name)
            shutil.copytree(kept / name, self.root / name, symlinks=True)

    def same(self, *argv, folder=None, answers=None, token=None, source=None, acting=None, concurrent=False, releases=None, start_over=False) -> dict:
        """Run both sides from the same start and check they agree, going back to it afterwards when asked. Gives main's side."""
        scripted, sides, before = {**(RELEASES if releases is None else releases), **(answers or {})}, [], self.root / "before"
        for name in ("work", "served"):
            shutil.copytree(self.root / name, before / name, symlinks=True)
        for run in (self.mains, self.rusts):
            self.put_back(before)
            side = run(argv, folder or self.work, self.variables, scripted, token, source if token else None, acting or {})
            sides.append({**side, **self.left_behind()})
        if start_over:
            self.put_back(before)
        shutil.rmtree(before)
        if concurrent:
            for side in sides:
                side["stdout"] = sorted(re.sub(r"\[\d+/(\d+)\]", r"[?/\1]", line) for line in side["stdout"].split("\n"))
                side["requests"]["in_order"].sort(key=json.dumps)
        self.assertEqual(sides[1], sides[0], argv)
        return sides[0]
