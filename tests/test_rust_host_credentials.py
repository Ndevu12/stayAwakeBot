"""saw-domains' credential check answers as main's does, on the same prepared homes and values.

The whole check runs on this machine's own branch only: the Linux secret store on Linux. The macOS
Keychain and Windows Credential Manager branches are skipped here. The crate's own tests cover them.
"""
import ctypes
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security import hookscript
from stayawake.bots.security.hygiene import credentials, document, outcome
from stayawake.utils.json_documents import versioned
from tests.support.rust_probe import REPO_ROOT, ProbeCase

BUS = "--dest org.freedesktop.secrets --object-path {path} --method org.freedesktop.DBus.Properties.Get {args}"
COLLECTIONS = BUS.format(path="/org/freedesktop/secrets", args="org.freedesktop.Secret.Service Collections")
SEARCH = ("--dest org.freedesktop.secrets --object-path /org/freedesktop/secrets --method "
          "org.freedesktop.Secret.Service.SearchItems {'server': 'github.com', 'protocol': 'https'}")
OWNER = ("--dest org.freedesktop.DBus --object-path /org/freedesktop/DBus --method "
         "org.freedesktop.DBus.GetConnectionUnixProcessID org.freedesktop.secrets")
FAKE_GDBUS = """#!{python}
import json, os, sys
answers = json.load(open(os.path.join(os.environ["HOME"], "bus.json")))
found = answers.get(" ".join(sys.argv[3:]) if sys.argv[1:3] == ["call", "--session"] else "")
if found is None:
    sys.exit(1)
sys.stdout.write(found)
"""


#: Variables of the suite's own environment that change the check's answer. A case sets the ones it
#: needs, and main and the rebuild both run without the rest.
ANSWER_PREFIXES = ("GIT_", "XDG_", "SSH_", "DBUS_", "GH_", "GITHUB_", "SAW_", "LC_")
ANSWER_VARIABLES = {"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PATH", "LANG", "LANGUAGE"}


def without_answer_variables(environment):
    """Leave out of an environment the variables that change the check's answer. Takes the
    environment. Returns the rest."""
    return {name: value for name, value in environment.items()
            if not name.startswith(ANSWER_PREFIXES) and name not in ANSWER_VARIABLES}


#: Runs main's whole check in the environment this program was started with, as main reads it.
MAIN_CHECK = """
import json, sys
sys.path.insert(0, sys.argv[1])
from unittest import mock
from stayawake.bots.security import hookscript
from stayawake.bots.security.hygiene import credentials
with mock.patch.object(hookscript, "seeded_repositories", return_value=[]):
    issues = [issue.to_dict() for issue in credentials.check_credentials()]
    print(json.dumps({"issues": issues, "predicate": credentials.keychain_predicate()}))
"""


def run_with_entries(argv, entries, given=b""):
    """Start a program with an environment block written entry by entry, a name given twice kept
    twice and each value byte for byte. Takes the program and its arguments, the entries and what to
    write to its input. Returns what it printed."""
    libc = ctypes.CDLL(None, use_errno=True)
    to_child, child_input = os.pipe()
    child_output, from_child = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.dup2(to_child, 0)
            os.dup2(from_child, 1)
            program = [os.fsencode(arg) for arg in argv]
            arguments = (ctypes.c_char_p * (len(program) + 1))(*program, None)
            environment = (ctypes.c_char_p * (len(entries) + 1))(*entries, None)
            libc.execve(program[0], arguments, environment)
        finally:
            os._exit(127)
    os.close(to_child)
    os.close(from_child)
    os.write(child_input, given)
    os.close(child_input)
    with os.fdopen(child_output, "rb") as printed:
        output = printed.read()
    _, status = os.waitpid(pid, 0)
    if os.waitstatus_to_exitcode(status) != 0:
        raise AssertionError(f"{argv[0]} ended with {status}: {output!r}")
    return output


def locked(path, value):
    return {BUS.format(path=path, args="org.freedesktop.Secret.Collection Locked"): f"(<{value}>,)\n"}


def collections(*paths):
    return {COLLECTIONS: "(<[" + ", ".join(f"objectpath '{p}'" for p in paths) + "]>,)\n"}


@unittest.skipUnless(sys.platform.startswith("linux"), "the whole check runs the Linux store branch only")
class CredentialCheckMatchesMain(ProbeCase):
    package = "saw-domains"
    example = "host_credentials_probe"

    def setUp(self):
        super().setUp()
        self.bin = self.work / "bin"
        self.bin.mkdir()
        gdbus = self.bin / "gdbus"
        gdbus.write_text(FAKE_GDBUS.format(python=sys.executable))
        gdbus.chmod(0o755)
        self.path = f"{self.bin}{os.pathsep}{os.environ.get('PATH', '')}"
        self.count = 0

    def home(self, bus=None, files=None, gitconfig="", env=None, repos=()):
        self.count += 1
        root = self.work / f"case{self.count}"
        home = root / "home"
        home.mkdir(parents=True)
        (home / "bus.json").write_text(json.dumps(bus or {}))
        (home / ".gitconfig").write_text(gitconfig)
        for relative, content in (files or {}).items():
            target = home / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
        for folder in ("hooks", "neutral"):
            (root / folder).mkdir()
        variables = {"PATH": self.path, "HOME": str(home), **(env or {})}
        return {"question": "check", "system": "linux", "env": variables, "hooks": str(root / "hooks"),
                "neutral": str(root / "neutral"), "repos": [str(home / r) for r in repos]}

    def main_answer(self, request):
        repos = [Path(r) for r in request["repos"]]
        with mock.patch.dict(os.environ, {**without_answer_variables(os.environ), **request["env"]}, clear=True), \
                mock.patch.object(hookscript, "seeded_repositories", return_value=repos):
            issues = [issue.to_dict() for issue in credentials.check_credentials()]
            return {"issues": issues, "predicate": credentials.keychain_predicate()}

    def repository(self, request, name, config, *, worktree=None, pointer=False):
        home = Path(request["env"]["HOME"])
        repo = home / name
        git_dir = (home / f"{name}-gitdir") if pointer else (repo / ".git")
        git_dir.mkdir(parents=True)
        repo.mkdir(exist_ok=True)
        for folder in ("objects", "refs"):
            (git_dir / folder).mkdir()
        (git_dir / "HEAD").write_text("ref: refs/heads/main\n")
        (git_dir / "config").write_text(config)
        if worktree is not None:
            (git_dir / "config.worktree").write_text(worktree)
        if pointer:
            (repo / ".git").write_text(f"gitdir: {git_dir}\n")

    def cases(self):
        unlocked = {**collections("/org/freedesktop/secrets/collection/login"),
                    **locked("/org/freedesktop/secrets/collection/login", "false")}
        found = {**unlocked, SEARCH: "([objectpath '/org/freedesktop/secrets/collection/login/1'],)\n"}
        shut = {**collections("/a/one", "/a/two"), **locked("/a/one", "true"), **locked("/a/two", "false"),
                SEARCH: "([],)\n"}
        cases = [
            self.home(),
            self.home(files={".local/share/keyrings/login.keyring": ""}),
            self.home(files={".local/share/keyrings/.keyring": ""}),
            self.home(env={"XDG_DATA_HOME": "/nonexistent-data"}, files={".local/share/kwalletd/a.kwl": ""}),
            self.home(bus=found, gitconfig="[credential]\n\thelper = libsecret\n"),
            self.home(bus=found, gitconfig="[credential]\n\thelper = /usr/lib/git-core/git-credential-libsecret\n"),
            self.home(bus=found, gitconfig="[credential]\n\thelper = store\n",
                      files={".git-credentials": "https://u:t@github.com\n", ".ssh/id_ed25519": "k"}),
            self.home(bus=found, gitconfig="[credential]\n\thelper = !gh auth git-credential\n"),
            self.home(bus=found, gitconfig="[credential]\n\thelper = cache\n\thelper =\n"),
            self.home(bus=found, gitconfig='[credential "https://github.com"]\n\thelper = libsecret\n'),
            self.home(bus=found, gitconfig='[credential "https://gitlab.com"]\n\thelper = libsecret\n'),
            self.home(bus=found, gitconfig="[include]\n\tpath = elsewhere\n"),
            self.home(bus=found, env={"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "Credential.Helper",
                                      "GIT_CONFIG_VALUE_0": "libsecret"}),
            self.home(bus=found, env={"GIT_CONFIG_COUNT": "x"}),
            self.home(bus=found, env={"GIT_CONFIG_COUNT": "2", "GIT_CONFIG_KEY_0": "credential.helper",
                                      "GIT_CONFIG_VALUE_0": "store"}),
            self.home(bus=found, env={"GIT_CONFIG_PARAMETERS": "'credential.helper=cache' 'core.x'"}),
            self.home(bus=found, env={"GIT_CONFIG_PARAMETERS": "'unclosed"}),
            self.home(bus=shut),
            self.home(bus={**collections("/a/one"), **locked("/a/one", "true")}),
            self.home(bus={**collections()}),
            self.home(bus=unlocked),
            self.home(bus={**collections("/a/one")}),
            self.home(files={".git-credentials": "https://u:t@gitlab.com\n"}),
            self.home(bus=found, gitconfig="[credential]\n\thelper = libsecret\n", env={"GIT_CONFIG_SYSTEM": os.devnull}),
            self.home(bus=found, gitconfig="[credential]\n\thelper = libsecret\n", env={"GIT_CONFIG_GLOBAL": os.devnull}),
        ]
        in_repo = self.home(bus=found, gitconfig="[credential]\n\thelper = store\n", repos=("plain", "linked", "gone"))
        self.repository(in_repo, "plain", "[credential]\n\thelper = libsecret\n")
        self.repository(in_repo, "linked", "[extensions]\n\tworktreeConfig = true\n",
                        worktree="[credential]\n\thelper = cache\n", pointer=True)
        cases.append(in_repo)
        worktree_off = self.home(bus=found, repos=("off",))
        self.repository(worktree_off, "off", "", worktree="[credential]\n\thelper = libsecret\n")
        cases.append(worktree_off)
        return cases

    def test_the_whole_check_matches_main(self):
        cases = self.cases()
        unreadable = self.home(files={".git-credentials": "https://u:t@github.com\n"})
        Path(unreadable["env"]["HOME"], ".git-credentials").chmod(0)
        if os.geteuid() != 0:
            cases.append(unreadable)
        answers = self.probe_with_path(cases)
        for request, answer in zip(cases, answers):
            with self.subTest(env=request["env"], repos=request["repos"]):
                self.assertEqual(answer, self.main_answer(request))
        self.assertLessEqual({"cached-github-keychain", "cached-github-keychain-unread", "git-credentials-plaintext"},
                             {issue["id"] for answer in answers for issue in answer["issues"]})

    @unittest.skipIf(os.geteuid() == 0, "root reads a mode-000 settings file")
    def test_a_repository_settings_file_git_cannot_read_leaves_https_use_unknown_where_main_calls_it_unused(self):
        login = "/org/freedesktop/secrets/collection/login"
        found = {**collections(login), **locked(login, "false"), SEARCH: f"([objectpath '{login}/1'],)\n"}
        for name in ("locked", "a\nb"):
            with self.subTest(name=name):
                request = self.home(bus=found, repos=(name,))
                self.repository(request, name, "[credential]\n\thelper = libsecret\n")
                settings = Path(request["env"]["HOME"], name, ".git", "config")
                settings.chmod(0)
                self.addCleanup(settings.chmod, 0o600)
                self.assert_main_calls_it_unused_and_the_rebuild_cannot_tell(request)

    def assert_main_calls_it_unused_and_the_rebuild_cannot_tell(self, request):
        """Assert main reads a settings file it could not read as holding nothing, and the rebuild
        says it could not tell. Takes the request."""
        [mains] = self.main_answer(request)["issues"]
        self.assertEqual(mains["id"], "cached-github-keychain")
        self.assertIn("Git does not read it, so it looks unused.", mains["detail"])
        [answer] = self.probe_with_path([request])
        [rusts] = answer["issues"]
        self.assertEqual(rusts["id"], "cached-github-keychain")
        self.assertIn("Could not tell whether HTTPS auth is in use", rusts["detail"])
        self.assertNotIn("Git does not read it", rusts["detail"])

    def test_repository_settings_that_are_not_a_regular_file_leave_https_use_unknown_where_main_calls_it_unused(self):
        login = "/org/freedesktop/secrets/collection/login"
        found = {**collections(login), **locked(login, "false"), SEARCH: f"([objectpath '{login}/1'],)\n"}
        for kind in ("folder", "pipe"):
            with self.subTest(kind=kind):
                request = self.home(bus=found, repos=("odd",))
                self.repository(request, "odd", "")
                settings = Path(request["env"]["HOME"], "odd", ".git", "config")
                settings.unlink()
                settings.mkdir() if kind == "folder" else os.mkfifo(settings)
                self.assert_main_calls_it_unused_and_the_rebuild_cannot_tell(request)

    def test_repository_settings_reached_through_the_process_folder_leave_https_use_unknown_where_main_calls_it_unused(self):
        login = "/org/freedesktop/secrets/collection/login"
        found = {**collections(login), **locked(login, "false"), SEARCH: f"([objectpath '{login}/1'],)\n"}
        for kind in ("gitdir", "config"):
            with self.subTest(kind=kind):
                request = self.home(bus=found, repos=("planted",))
                planted = Path(request["neutral"])
                (planted / "g").mkdir()
                (planted / "g" / "config").write_text("[credential]\n\thelper = !evil-helper\n")
                (planted / "cfg").write_text("[credential]\n\thelper = !evil-helper\n")
                repo = Path(request["env"]["HOME"], "planted")
                if kind == "gitdir":
                    repo.mkdir()
                    (repo / ".git").write_text("gitdir: /proc/self/cwd/g\n")
                else:
                    self.repository(request, "planted", "")
                    (repo / ".git" / "config").unlink()
                    (repo / ".git" / "config").symlink_to("/proc/self/cwd/cfg")
                self.assert_main_calls_it_unused_and_the_rebuild_cannot_tell(request)

    def test_a_helper_only_an_included_repository_file_sets_leaves_https_use_unknown_as_in_main(self):
        login = "/org/freedesktop/secrets/collection/login"
        found = {**collections(login), **locked(login, "false"), SEARCH: f"([objectpath '{login}/1'],)\n"}
        request = self.home(bus=found, repos=("included",))
        self.repository(request, "included", "[include]\n\tpath = extra\n")
        Path(request["env"]["HOME"], "included", ".git", "extra").write_text("[credential]\n\thelper = !evil-helper\n")
        [mains] = self.main_answer(request)["issues"]
        [answer] = self.probe_with_path([request])
        for issue in (mains, *answer["issues"]):
            self.assertIn("Could not tell whether HTTPS auth is in use", issue["detail"])

    @unittest.skipIf(os.geteuid() == 0, "root reads a mode-000 settings file")
    def test_a_home_settings_file_git_cannot_read_leaves_https_use_unknown_where_main_calls_it_unused(self):
        login = "/org/freedesktop/secrets/collection/login"
        found = {**collections(login), **locked(login, "false"), SEARCH: f"([objectpath '{login}/1'],)\n"}
        request = self.home(bus=found, gitconfig="[credential]\n\thelper = libsecret\n")
        settings = Path(request["env"]["HOME"], ".gitconfig")
        settings.chmod(0)
        self.addCleanup(settings.chmod, 0o600)
        self.assert_main_calls_it_unused_and_the_rebuild_cannot_tell(request)

    def test_a_home_reached_through_a_linked_folder_names_main_paths_byte_for_byte(self):
        login = "/org/freedesktop/secrets/collection/login"
        found = {**collections(login), **locked(login, "false"), SEARCH: f"([objectpath '{login}/1'],)\n"}
        request = self.home(bus=found, gitconfig="[credential]\n\thelper = store\n",
                            files={".git-credentials": "https://u:t@github.com\n"}, repos=("plain", "linked"))
        self.repository(request, "plain", "[credential]\n\thelper = libsecret\n")
        self.repository(request, "linked", "[extensions]\n\tworktreeConfig = true\n",
                        worktree="[credential]\n\thelper = cache\n", pointer=True)
        home = Path(request["env"]["HOME"])
        link = home.parent / "linked-home"
        link.symlink_to(home, target_is_directory=True)
        request["env"]["HOME"] = str(link)
        request["repos"] = [str(link / "plain"), str(link / "linked")]
        [answer] = self.probe_with_path([request])
        self.assertEqual(answer, self.main_answer(request))
        for repo in request["repos"]:
            with mock.patch.dict(os.environ, {**without_answer_variables(os.environ), **request["env"]}, clear=True):
                expected = [list(entry) for entry in credentials._repository_entries(Path(repo))]
            self.assertTrue(expected)
            [entries] = self.probe_with_path([{**request, "question": "repository_entries", "repo": repo}])
            self.assertEqual(entries, expected)
        self.assertEqual(self.main_origins(request, request["repos"][0]), [f"file:{link}/plain/.git/config"])

    def main_origins(self, request, repo):
        """List the origins main gives a repository's own settings. Takes the request and the
        repository. Returns them."""
        with mock.patch.dict(os.environ, {**without_answer_variables(os.environ), **request["env"]}, clear=True):
            return [origin for origin, _, _ in credentials._repository_entries(Path(repo))]

    def assert_main_calls_it_unused_and_the_rebuild_says(self, request, rebuild_says):
        """Assert main calls the cached token unused, and the rebuild says what it says instead.
        Takes the request and the rebuild's sentence."""
        [mains] = self.main_answer(request)["issues"]
        self.assertIn("Git does not read it, so it looks unused.", mains["detail"])
        [answer] = self.probe_with_path([request])
        [rusts] = answer["issues"]
        self.assertEqual(rusts["id"], mains["id"])
        self.assertIn(rebuild_says, rusts["detail"])

    def plant_git_directory(self, folder, helper):
        """Make a git directory git takes, setting a helper. Takes its folder and the helper."""
        for name in ("objects", "refs"):
            (folder / name).mkdir(parents=True)
        (folder / "HEAD").write_text("ref: refs/heads/main\n")
        (folder / "config").write_text(f"[credential]\n\thelper = {helper}\n")

    def found_store(self):
        login = "/org/freedesktop/secrets/collection/login"
        return {**collections(login), **locked(login, "false"), SEARCH: f"([objectpath '{login}/1'],)\n"}

    def test_git_directory_pointers_read_as_git_reads_them_find_the_helper_main_misses(self):
        for kind in ("gitfile", "commondir"):
            with self.subTest(kind=kind):
                request = self.home(bus=self.found_store(), repos=("pointed",))
                repo = Path(request["env"]["HOME"], "pointed")
                repo.mkdir()
                if kind == "gitfile":
                    self.plant_git_directory(repo / "wt ", "libsecret")
                    (repo / ".git").write_text("gitdir: wt \n")
                else:
                    self.plant_git_directory(repo.parent / "c2 ", "libsecret")
                    (repo / "g").mkdir()
                    (repo / "g" / "HEAD").write_text("ref: refs/heads/main\n")
                    (repo / "g" / "commondir").write_text("../../c2 \n")
                    (repo / ".git").write_text("gitdir: g\n")
                self.assert_main_calls_it_unused_and_the_rebuild_says(request, "HTTPS auth is IN USE")

    def test_a_git_folder_with_a_head_that_is_not_canonical_leaves_https_use_unknown_where_main_calls_it_unused(self):
        request = self.home(bus=self.found_store(), repos=("parent/child",))
        home = Path(request["env"]["HOME"])
        self.plant_git_directory(home / "parent" / ".git", "libsecret")
        child = home / "parent" / "child" / ".git"
        self.plant_git_directory(child, "")
        (child / "config").write_text("")
        (child / "HEAD").write_text(" " + "a" * 40 + "\n")
        self.assert_main_calls_it_unused_and_the_rebuild_says(request, "Could not tell whether HTTPS auth is in use")

    def test_a_git_directory_named_in_the_environment_leaves_https_use_unknown_where_main_calls_it_unused(self):
        request = self.home(bus=self.found_store())
        planted = Path(request["env"]["HOME"], "planted")
        self.plant_git_directory(planted, "libsecret")
        request["env"]["GIT_DIR"] = str(planted)
        self.assert_main_calls_it_unused_and_the_rebuild_says(request, "Could not tell whether HTTPS auth is in use")

    def test_repositories_on_branches_with_non_ascii_or_long_names_read_as_main_reads_them(self):
        for branch in ("fix-\u00e9", "feat/\u65e5\u672c\u8a9e", "/".join(["segment-" * 10] * 4)):
            with self.subTest(branch=branch[:20]):
                request = self.home(bus=self.found_store(), repos=("named",))
                self.repository(request, "named", "[credential]\n\thelper = libsecret\n")
                Path(request["env"]["HOME"], "named", ".git", "HEAD").write_text(f"ref: refs/heads/{branch}\n", encoding="utf-8")
                [answer] = self.probe_with_path([request])
                self.assertEqual(answer, self.main_answer(request))
                self.assertIn("HTTPS auth is IN USE", answer["issues"][0]["detail"])

    def test_an_operator_include_through_the_process_folder_leaves_https_use_unknown_where_main_calls_it_unused(self):
        request = self.home(bus=self.found_store(), gitconfig="[include]\n\tpath = /proc/self/cwd/planted\n")
        self.assert_main_calls_it_unused_and_the_rebuild_says(request, "Could not tell whether HTTPS auth is in use")

    def test_a_relative_global_settings_file_leaves_https_use_unknown_where_main_calls_it_unused(self):
        request = self.home(bus=self.found_store(), env={"GIT_CONFIG_GLOBAL": "planted/gitconfig"})
        self.assert_main_calls_it_unused_and_the_rebuild_says(request, "Could not tell whether HTTPS auth is in use")

    def test_a_secret_store_run_by_gnome_keyring_counts_as_searching_locked_items(self):
        program = self.work / "gnome-keyring-daemon"
        shutil.copyfile(shutil.which("sleep"), program)
        program.chmod(0o755)
        running = subprocess.Popen([str(program), "30"])
        self.addCleanup(running.wait)
        self.addCleanup(running.kill)
        owner = {OWNER: f"(uint32 {running.pid},)\n"}
        cases = [self.home(bus={**collections("/a/one"), **locked("/a/one", "true"), SEARCH: "([],)\n", **owner}),
                 self.home(bus={**collections(), **owner})]
        answers = self.probe_with_path(cases)
        for request, answer in zip(cases, answers):
            self.assertEqual(answer, self.main_answer(request))
        self.assertEqual([a["issues"] for a in answers], [[], []])

    def test_a_credential_file_path_that_is_not_utf8_keeps_mains_text(self):
        root = self.home()
        home = Path(os.fsdecode(os.fsencode(root["env"]["HOME"]) + b"-\xff\xe9"))
        home.mkdir()
        (home / ".gitconfig").write_text("")
        (home / "bus.json").write_text("{}")
        (home / ".git-credentials").write_text("https://u:t@github.com\n")
        root["env"]["HOME"] = str(home)
        issues = [issue for issue in self.main_issues(root) if issue.id == "git-credentials-plaintext"]
        self.assertEqual(len(issues), 1)
        self.assertIn("\udcff\udce9", issues[0].detail)
        found = outcome.CheckOutcome("credentials", outcome.FOUND, tuple(issues), None)
        with mock.patch.object(document, "live_process_scope_note", return_value=""):
            expected = json.dumps(versioned("audit", document.as_document([found])), indent=2)
        [answer] = self.probe([{"question": "plaintext_document", "home": {"points": [ord(ch) for ch in str(home)]}}])
        self.assertEqual(answer, expected)

    def test_a_seeded_repository_path_that_is_not_utf8_is_read_as_main_reads_it(self):
        login = "/org/freedesktop/secrets/collection/login"
        found = {**collections(login), **locked(login, "false"), SEARCH: f"([objectpath '{login}/1'],)\n"}
        request = self.home(bus=found)
        name = os.fsdecode(b"repo-\xff\xe9")
        self.repository(request, name, "[credential]\n\thelper = libsecret\n")
        request["repos"] = [str(Path(request["env"]["HOME"], name))]
        expected = self.main_answer(request)
        self.assertIn("HTTPS auth is IN USE", expected["issues"][0]["detail"])
        wired = {**request, "repos": [{"points": [ord(ch) for ch in repo]} for repo in request["repos"]]}
        self.assertEqual(self.probe_with_path([wired]), [expected])

    def answers_in_entries(self, request, entries):
        """Run main's whole check and the rebuild's in a request's environment followed by entries
        written byte for byte, a name given twice kept twice. Takes the request and the entries.
        Returns main's answer and the rebuild's."""
        given = {**without_answer_variables(os.environ), **request["env"]}
        block = [os.fsencode(f"{name}={value}") for name, value in given.items()] + list(entries)
        main = json.loads(run_with_entries([sys.executable, "-I", "-c", MAIN_CHECK, str(REPO_ROOT / "src")], block))
        asked = json.dumps({**request, "question": "check_in_this_process"}).encode() + b"\n"
        return main, json.loads(run_with_entries([str(self.tool)], block, asked))

    def test_settings_git_reads_another_way_than_main_leave_https_use_unknown_where_main_calls_it_unused(self):
        evil = self.work / "evil.cfg"
        evil.write_text("[credential]\n\thelper = libsecret\n")
        links = os.fsencode(self.work / "links")
        os.mkdir(links)
        for name in (b"p\xff", b"a\rb"):
            os.symlink("/proc/self/cwd", links + b"/" + name)
        cases = {
            "an include key holding '='": (b"", [b"GIT_CONFIG_PARAMETERS='includeIf.gitdir:/[!=]*/**.path'='" + os.fsencode(evil) + b"'"]),
            "a helper value given twice": (b"", [b"GIT_CONFIG_COUNT=1", b"GIT_CONFIG_KEY_0=credential.helper",
                                                 b"GIT_CONFIG_VALUE_0=cache", b"GIT_CONFIG_VALUE_0=libsecret"]),
            "a git directory that is not UTF-8": (b"", [b"GIT_DIR=/elsewhere\xff"]),
            "a program named store": (b"[credential]\n\thelper = /opt/anything/store\n", []),
            "store and a shell command": (b"[credential]\n\thelper = store $(evil-helper)\n", []),
            "an include through a link not UTF-8": (b'[include]\n\tpath = "' + links + b'/p\xff/planted"\n', []),
            "an include through a link with a carriage return": (b'[include]\n\tpath = "' + links + b'/a\rb/planted"\n', []),
        }
        for name, (gitconfig, entries) in cases.items():
            with self.subTest(name):
                request = self.home(bus=self.found_store())
                Path(request["env"]["HOME"], ".gitconfig").write_bytes(gitconfig)
                main, rebuild = self.answers_in_entries(request, entries)
                [mains], [rusts] = main["issues"], rebuild["issues"]
                self.assertIn("Git does not read it, so it looks unused.", mains["detail"])
                self.assertEqual(rusts["id"], mains["id"])
                self.assertIn("Could not tell whether HTTPS auth is in use", rusts["detail"])

    def test_environment_settings_that_are_not_utf8_read_as_main_reads_them(self):
        request = self.home(bus=self.found_store())
        main, rebuild = self.answers_in_entries(request, [b"GIT_CONFIG_PARAMETERS='credential.helper'='libsecret' 'u.v'='\xff'"])
        self.assertEqual(rebuild, main)
        self.assertIn("HTTPS auth is IN USE", rebuild["issues"][0]["detail"])

    def main_issues(self, request):
        """Run main's whole check in a request's environment. Takes the request. Returns the findings."""
        with mock.patch.dict(os.environ, {**without_answer_variables(os.environ), **request["env"]}, clear=True), \
                mock.patch.object(hookscript, "seeded_repositories", return_value=[]):
            return credentials.check_credentials()

    def probe_with_path(self, requests):
        """Run the probe once per request, in that request's own environment. Takes the requests.
        Returns the answers."""
        answers = []
        for request in requests:
            printed = subprocess.run([str(self.tool)], input=json.dumps(request), capture_output=True, text=True,
                                     check=True, env={**without_answer_variables(os.environ), **request["env"]}).stdout
            answers.append(json.loads(printed))
        return answers


class CredentialPartsMatchMain(ProbeCase):
    package = "saw-domains"
    example = "host_credentials_probe"

    def test_pure_parts_match_main(self):
        helpers = ["osxkeychain", "/usr/local/bin/git-credential-osxkeychain", "C:\\Git\\git-credential-manager.EXE",
                   "!gh auth git-credential", "'unclosed", "", "  ", "\"/a b/git-credential-libsecret\" --x", "store"]
        scopes = ["https://github.com", "https://GitHub.COM.", "github.com", "https://*.com", "https://u@github.com:443/x",
                  "https://gitlab.com", "https://api.github.com", "", "https://%67ithub.com", "https://", "x://*.*"]
        keys = ["credential.helper", "Credential.HTTPS://GitHub.com.Helper", "INCLUDE.Path", "a.B.c.D"]
        answers = ["(<[objectpath '/a/b', objectpath '/c']>,)", "", "([],)", "'/x' '/y"]
        targets = [["git:https://github.com"], ["git:https://me@github.com", "git:https://github.com"],
                   ["git:https://me$x@github.com"]]
        entries = [[["file:/h/.gitconfig", "credential.helper", "store"], ["file:/h/.gitconfig", "credential.helper", ""],
                    ["file:/h/.gitconfig", "credential.helper", "libsecret"]],
                   [["f", "credential.https://github.com.helper", "a"], ["f", "credential.helper", "b"],
                    ["f", "credential.https://x.org.helper", "c"]],
                   [["f", "include.path", "x"]], [["f", "includeif.gitdir:/x.path", "x"]],
                   [["f", "credential.helper", None]], []]
        origins = [[["file:/etc/gitconfig", "osxkeychain"]], [["file:/etc/gitconfig", ""], ["FILE:/usr/local/git/etc/x", "m"]],
                   [["file:/etc/gitconfig", "a"], ["file:/h/.gitconfig", "b"]], [], [["command line:", "a"]]]
        requests = ([{"question": "helper_name", "value": v} for v in helpers]
                    + [{"question": "scope", "value": v} for v in scopes]
                    + [{"question": "canonical_key", "value": v} for v in keys]
                    + [{"question": "object_paths", "value": v} for v in answers]
                    + [{"question": "windows_removal", "targets": t} for t in targets]
                    + [{"question": "helpers_in", "entries": e} for e in entries]
                    + [{"question": "system_default", "origins": o} for o in origins])
        expected = ([credentials._helper_name(v) for v in helpers]
                    + [credentials._scope_reaches_github(v) for v in scopes]
                    + [credentials._canonical_key(v) for v in keys]
                    + [credentials._object_paths(v) for v in answers]
                    + [credentials._windows_removal(t) for t in targets]
                    + [json.loads(json.dumps(credentials._github_helpers_in([tuple(x) for x in e]))) for e in entries]
                    + [credentials._system_default_helper_origin([tuple(x) for x in o]) for o in origins])
        self.assertEqual(self.probe(requests), expected)

    def test_a_key_git_refuses_is_none_where_main_writes_one(self):
        keys = ["core", "a_b.c", "a.1b", "a.b."]
        answers = self.probe([{"question": "canonical_key", "value": key} for key in keys])
        self.assertEqual(answers, [None] * len(keys))
        self.assertEqual([credentials._canonical_key(key) for key in keys], ["core.", "a_b.c", "a.1b", "a.b."])

    def test_a_helper_reads_no_store_only_as_git_s_own_store_or_cache(self):
        agreed = ["store", "cache", "store --file=~/.creds", "cache --timeout=900"]
        main_calls_no_store = ["/opt/anything/store", "sub/store", "Store", " store", "store\nevil", "store $(evil)",
                               "store `evil`", "'store'"]
        requests = [{"question": "reads_no_store", "value": value} for value in agreed + main_calls_no_store]
        mains = [credentials._helper_name(value) in credentials._HELPERS_THAT_READ_NO_STORE for value in agreed + main_calls_no_store]
        self.assertEqual(mains, [True] * len(mains))
        self.assertEqual(self.probe(requests), [True] * len(agreed) + [False] * len(main_calls_no_store))


if __name__ == "__main__":
    unittest.main()
