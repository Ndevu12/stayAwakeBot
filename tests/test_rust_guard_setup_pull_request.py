"""The Rust `saw guard setup --pr` and `--remote` push the branch main pushes, send GitHub the requests main
sends and say what main says, for the same repositories, sign-in and answers."""
import json
import unittest

from tests.support.guard_setup_sides import BRANCH, OPEN_GATES, GuardSetupSides
from tests.test_rust_guard_check_drift import API, TOKEN, repositories_page

GATE = ".github/workflows/saw-guard.yml"
HTTPS, SSH = "https://github.com/acme/app.git", "git@github.com:acme/app.git"


def signed_in(scopes: str | None = "repo, workflow", login: str = "someone") -> dict:
    """Script a sign-in: its account, and the scopes GitHub names for it, or none."""
    return {f"GET {API}/user": {"status": 200, "body": json.dumps({"login": login})},
            f"GET {API}/rate_limit": {"status": 200, "body": "{}", "headers": {} if scopes is None else {"X-OAuth-Scopes": scopes}}}


def pull_requests(slug: str = "acme/app", found: tuple = (), created: tuple = (201, {}), head: str = "acme") -> dict:
    """Script a repository's open guard pull requests and its answer to a new one."""
    opened = {"number": 7, "html_url": f"https://github.com/{slug}/pull/7"} | created[1]
    held = json.dumps([{"number": number, "html_url": f"https://github.com/{slug}/pull/{number}"} for number in found])
    listing = {f"GET {API}/repos/{slug}/pulls?state=open&head={head}:{BRANCH}": {"status": 200, "body": held}}
    return {**listing, f"POST {API}/repos/{slug}/pulls": {"status": created[0], "body": json.dumps(opened)},
            **{f"PATCH {API}/repos/{slug}/pulls/{number}": {"status": 200, "body": "{}"} for number in found}}


class GuardSetupProposesWhatMainProposes(GuardSetupSides):
    """Compares runs that push a branch, open a pull request or refuse to."""

    def proposed(self, *argv, scripted=None, **kept) -> dict:
        """Run both sides with a sign-in that may open the pull request, or the one the script gives."""
        return self.same(*argv, answers={**signed_in(), **pull_requests(), **(scripted or {})}, **{"token": TOKEN, "source": "gh", "start_over": True, **kept})

    def test_opens_a_pull_request_for_each_change(self):
        for name, text in {"none": None, "behind": OPEN_GATES["behind"], "degraded": OPEN_GATES["floating"], "healthy": OPEN_GATES["healthy"], "tag": OPEN_GATES["tag"],
                           "other": OPEN_GATES["saw-run"]}.items():
            repo = self.repository(name, {GATE: text} if text else {}, f"https://github.com/acme/{name}.git")
            with self.subTest(gate=name):
                side = self.proposed(str(repo), "--pr", scripted=pull_requests(f"acme/{name}"))
                self.assertEqual(bool(side["branches"][f"work/{name}"]), name not in ("healthy", "other"), side)
                self.proposed(str(repo), "--pr", "--dry-run", scripted=pull_requests(f"acme/{name}"))

    def test_updates_the_open_pull_request_and_its_branch(self):
        repo = self.repository("app", {}, HTTPS)
        self.assertIn("updated existing guard PR #3", self.proposed(str(repo), "--pr", scripted=pull_requests(found=(3,)))["stdout"])
        self.git(repo, "branch", BRANCH)
        self.git(repo, "push", "-q", str(self.served / "acme/app.git"), BRANCH)
        self.assertIn("#3", self.proposed(str(repo), "--pr", scripted=pull_requests(found=(3,)))["stdout"])
        self.git(repo, "checkout", "-q", BRANCH)
        self.write(repo, GATE, OPEN_GATES["behind"])
        self.commit(repo, "an earlier proposal")
        self.git(repo, "push", "-q", str(self.served / "acme/app.git"), BRANCH)
        self.git(repo, "checkout", "-q", "main")
        self.proposed(str(repo), "--pr", scripted=pull_requests(found=(3,)))

    def test_plans_from_the_branch_github_has(self):
        repo = self.repository("app", {}, HTTPS, branches=("develop",))
        other = self.repository("other", {})
        self.git(other, "pull", "-q", "--allow-unrelated-histories", "--no-rebase", "--no-edit", str(self.served / "acme/app.git"), "develop")
        self.write(other, GATE, OPEN_GATES["behind"])
        self.commit(other, "a gate")
        self.git(other, "push", "-q", str(self.served / "acme/app.git"), "HEAD:develop")
        self.write(repo, "uncommitted.txt", "kept\n")
        self.proposed(str(repo), "--pr", "-b", "develop")
        self.proposed(str(repo), "--pr", "-b", "main", "-b", "develop")

    def test_an_ssh_origin_needs_only_what_a_fix_pull_request_needs(self):
        for origin in (HTTPS, SSH, "ssh://git@github.com/acme/app.git"):
            repo = self.repository(f"app-{len(origin)}", {}, None)
            if not (self.served / "acme/app.git").exists():
                self.git(repo, "clone", "-q", "--bare", str(repo), str(self.served / "acme/app.git"))
            self.git(repo, "remote", "add", "origin", origin)
            for scopes in ("repo", "public_repo", "read:org", None):
                with self.subTest(origin=origin, scopes=scopes):
                    said = self.proposed(str(repo), "--pr", scripted=signed_in(scopes))["stdout"]
                    if scopes == "repo":
                        self.assertEqual("opened guard PR" in said, origin != HTTPS, said)

    def test_a_push_https_refuses_goes_over_ssh(self):
        repo = self.repository("app", {}, HTTPS)
        for refusal in ("ERROR: Could not read from remote repository.", "fatal: Authentication failed for 'https://github.com/acme/app.git/'",
                        "refusing to allow an OAuth App to create or update workflow without `workflow` scope", "remote: Permission to acme/app.git denied to someone."):
            (self.served / "https-refusal").write_text(refusal + "\n")
            with self.subTest(refusal=refusal):
                self.proposed(str(repo), "--pr")

    def test_a_refused_push_goes_to_a_fork_or_keeps_a_patch(self):
        locked = self.repository("locked", {}, "https://github.com/acme/locked.git")
        (self.served / "someone").mkdir()
        self.git(locked, "clone", "-q", "--bare", str(locked), str(self.served / "someone/locked.git"))
        forked = {f"POST {API}/repos/acme/locked/forks": {"status": 202, "body": json.dumps({"full_name": "someone/locked"})},
                  f"GET {API}/repos/someone/locked": {"status": 200, "body": json.dumps({"full_name": "someone/locked"})},
                  **pull_requests("acme/locked", head="someone")}
        self.assertIn("guard fork PR #7", self.proposed(str(locked), "--pr", scripted=forked)["stdout"])
        kept = self.proposed(str(locked), "--pr")
        self.assertIn("saved a patch at", kept["stdout"])
        self.assertTrue([name for name in kept["files"] if name.endswith(".patch")])

    def test_a_pull_request_github_will_not_open(self):
        repo = self.repository("app", {}, HTTPS)
        for status, message in ((403, "GitHub Actions is not permitted to create or approve pull requests."), (422, "Validation Failed"), (403, "Resource not accessible")):
            with self.subTest(message=message):
                self.proposed(str(repo), "--pr", scripted=pull_requests(created=(status, {"message": message})))

    def test_refusals_before_any_push(self):
        repo, alone = self.repository("app", {}, HTTPS), self.repository("alone", {})
        self.assertIn("no GitHub origin", self.proposed(str(alone), "--pr")["stdout"])
        self.assertEqual(self.proposed(str(repo), "--pr", token=None, source=None)["branches"]["work/app"], "")
        self.proposed(str(repo), "--pr", acting={"acme/app": {"refused": "the App is not installed on acme/app"}})
        self.proposed(str(repo), "--pr", source="github-app")
        self.proposed(str(repo), "--pr", scripted={f"GET {API}/user": {"status": 401, "body": "{}"}, f"GET {API}/rate_limit": {"status": 401, "body": "{}"}})
        occupied = self.repository("occupied", {GATE: "on: push\njobs: {}\n"}, "https://github.com/acme/occupied.git")
        self.proposed(str(occupied), "--pr")

    def test_a_branch_someone_has_checked_out_and_a_file_not_to_write_through(self):
        held = self.repository("held", {}, "https://github.com/acme/held.git")
        self.git(held, "checkout", "-q", "-b", BRANCH)
        self.proposed(str(held), "--pr", "-b", "main", scripted=pull_requests("acme/held"))
        linked = self.new_repo("work/linked")
        self.write(linked, "elsewhere.yml", "kept\n")
        (linked / ".github/workflows").mkdir(parents=True)
        (linked / GATE).symlink_to("../../elsewhere.yml")
        self.commit(linked, "init")
        self.git(linked, "clone", "-q", "--bare", str(linked), str(self.served / "acme/linked.git"))
        self.git(linked, "remote", "add", "origin", "https://github.com/acme/linked.git")
        self.proposed(str(linked), "--pr", scripted=pull_requests("acme/linked"))

    def test_a_workflow_folder_the_repository_ignores(self):
        for name, ignored in {"whole": ".github/\n", "file": "*.yml\n", "kept": "*.yml\n!saw-guard.yml\n", "nested": ""}.items():
            files = {".gitignore": ignored} if ignored else {".github/.gitignore": "workflows\n"}
            repo = self.repository(f"ignoring-{name}", {}, None)
            for path, text in files.items():
                self.write(repo, path, text)
            self.git(repo, "add", "-Af")
            self.git(repo, "commit", "-qm", "ignores")
            self.git(repo, "clone", "-q", "--bare", str(repo), str(self.served / f"acme/ignoring-{name}.git"))
            self.git(repo, "remote", "add", "origin", f"https://github.com/acme/ignoring-{name}.git")
            with self.subTest(ignored=name):
                self.proposed(str(repo), "--pr", scripted=pull_requests(f"acme/ignoring-{name}"))
        (self.home / ".config/git").mkdir(parents=True)
        (self.home / ".config/git/ignore").write_text("*.yml\n")
        repo = self.repository("ignored-by-its-owner", {}, "https://github.com/acme/ignored-by-its-owner.git")
        with self.subTest(ignored="by the operator's own settings"):
            self.proposed(str(repo), "--pr", scripted=pull_requests("acme/ignored-by-its-owner"))

    def test_a_signed_commit_is_not_called_unsigned(self):
        key = self.ssh_signing_key()
        repo = self.repository("app", {}, HTTPS)
        for name, value in {"gpg.format": "ssh", "user.signingkey": str(key), "commit.gpgsign": "true"}.items():
            self.git(repo, "config", name, value)
        self.assertNotIn("UNSIGNED", self.proposed(str(repo), "--pr")["stdout"])
        self.git(repo, "config", "user.signingkey", str(self.root / "no-such-key"))
        self.assertIn("UNSIGNED", self.proposed(str(repo), "--pr")["stdout"])


class GuardSetupReachesGithubAsMainDoes(GuardSetupSides):
    """Compares runs over GitHub's repositories, each cloned for the run."""

    def on_github(self, *argv, scripted=None, **kept) -> dict:
        """Run both sides over GitHub repositories with a sign-in that may open pull requests."""
        return self.same(*argv, answers={**signed_in(), **(scripted or {})}, **{"token": TOKEN, "source": "gh", "start_over": True, **kept})

    def test_a_repository_with_a_long_history_is_cloned_and_proposed_to(self):
        repo = self.repository("deep", {}, None)
        for number in range(60):
            self.git(repo, "commit", "-q", "--allow-empty", "-m", f"commit {number}")
        (self.served / "acme").mkdir()
        self.git(repo, "clone", "-q", "--bare", str(repo), str(self.served / "acme/deep.git"))
        self.assertIn("opened guard PR #7", self.on_github("--remote", "acme/deep", scripted=pull_requests("acme/deep"))["stdout"])
        self.on_github("--remote", "acme/deep", "--dry-run")

    def test_repositories_named_by_owner_or_line(self):
        for name, text in {"new": None, "old": OPEN_GATES["behind"], "kept": OPEN_GATES["healthy"]}.items():
            self.repository(name, {GATE: text} if text else {}, f"https://github.com/acme/{name}.git")
        scripted = {**pull_requests("acme/new"), **pull_requests("acme/old", found=(4,)), **pull_requests("acme/kept"),
                    f"GET {API}/orgs/acme/repos?per_page=100&page=1&type=all": repositories_page("acme/new", "acme/old", ("acme/copy", True), "acme/kept"),
                    f"GET {API}/users/acme/repos?per_page=100&page=1&type=all": repositories_page("acme/new", "acme/kept"),
                    f"GET {API}/user/repos?per_page=100&page=1&affiliation=owner": repositories_page("acme/old")}
        self.assertIn("acme/old", self.on_github("--org", "acme", "-j", "1", scripted=scripted)["stdout"])
        self.assertIn("acme/kept", self.on_github("--user", "acme", "-j", "1", scripted=scripted)["stdout"])
        self.assertIn("updated existing guard PR #4", self.on_github("--remote", "-j", "1", scripted=scripted)["stdout"])
        self.on_github("--remote", "acme/new", "acme/old", "acme/gone", "-j", "1", scripted=scripted)
        self.on_github("--remote", "acme/new", "acme/old", "acme/kept", "acme/gone", "-j", "3", scripted=scripted, concurrent=True)
        self.on_github("--org", "nobody", "-j", "1", scripted={f"GET {API}/orgs/nobody/repos?per_page=100&page=1&type=all": repositories_page()})

    def test_who_may_set_up_github_repositories(self):
        self.repository("app", {}, HTTPS)
        self.on_github("--remote", "acme/app", token=None, source=None)
        self.on_github("--remote", "not-a-slug")
        self.on_github("--remote", scripted={f"GET {API}/user/repos?per_page=100&page=1&affiliation=owner": repositories_page()})
        for scopes in ("repo", "read:org", None):
            self.on_github("--remote", "acme/app", scripted={**signed_in(scopes), **pull_requests()})
        self.on_github("--remote", "acme/app", source="github-app", scripted=pull_requests())
        self.on_github("--remote", "acme/app", acting={"acme/app": {"refused": "the App is not installed on acme/app"}}, scripted=pull_requests())


del GuardSetupSides

if __name__ == "__main__":
    unittest.main()
