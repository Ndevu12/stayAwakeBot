"""The Rust `saw scan` lists the GitHub repositories of the users and organizations a line or the config names, and
of the signed-in account, the way main does: the same requests to GitHub's API, the same streams, status and
files. GitHub's answers come from a script on both sides, each listed repository is cloned from this machine by
`tests.support.remote_stand_in`, and no network is reached. Tokens and the App's key are fake and built at runtime."""
import json
import os
import shutil
import subprocess
import unittest
from unittest import mock

from stayawake.lib import github_app
from tests.support.gitrepo import GitSandbox
from tests.support.remote_stand_in import GithubServedHere
from tests.support.rust_probe import built_example
from tests.support.scan_report_runs import NOW
from tests.support.scan_report_sides import BothSides

TOKEN = "-".join(["fake", "token", "for", "tests"])
SIGNED_IN = {"GH_SECURITY_TOKEN": TOKEN}
OPENSSL = shutil.which("openssl")


def repository(full_name: str, fork: bool = False, archived: bool = False) -> dict:
    return {"full_name": full_name, "fork": fork, "archived": archived}


def page(*repositories: dict) -> dict:
    """Script one answer listing repositories."""
    return {"status": 200, "body": json.dumps(list(repositories))}


USER_REPO = repository("your-user/user-repo")
FORKED = repository("your-user/forked-repo", fork=True)
ARCHIVED = repository("your-user/archived-repo", archived=True)
CLEAN = repository("your-org/clean-repo")
INFECTED = repository("your-org/infected-repo")
# A full first page: three repositories and 97 forks that are archived too, none of which a listing keeps by default.
FULL_PAGE = page(USER_REPO, FORKED, ARCHIVED,
                 *(repository(f"your-user/filler-{index:02d}", fork=True, archived=True) for index in range(97)))


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class RemoteAccountsAreListedAsMainListsThem(GithubServedHere, BothSides, GitSandbox):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.probe = built_example("saw-cli", "scan_probe")

    def setUp(self):
        super().setUp()
        for slug in ("your-user/user-repo", "your-user/forked-repo", "your-user/archived-repo", "your-org/clean-repo"):
            self.serve(slug)
        self.serve("your-org/infected-repo", infected=True)

    def listed(self, *argv: str, answers: list, extra: dict = None) -> dict:
        """Run both sides of a remote scan line with GitHub's answers scripted, and require the same streams,
        status, files and requests, with no clone left behind. Gives main's run."""
        scanned = self.both(*argv, extra={**self.git_setup, **(extra or {})}, answers=answers, any_order=True)
        self.assertNotIn("via gh", scanned["stderr"])
        self.assertEqual(sorted(self.root.glob("saw-run-*/a-remote-scan/*")), [])
        return scanned

    def config(self, github: dict) -> str:
        """Write a config naming `targets.github`, and give its path."""
        lines = ["targets:", "  github:"]
        for key, value in github.items():
            if isinstance(value, list):
                lines += [f"    {key}:", *(f"      - {item}" for item in value)]
            else:
                lines.append(f"    {key}: {json.dumps(value)}")
        path = self.root / "saw.yml"
        path.write_text("\n".join(lines) + "\n")
        return str(path)

    def urls(self, scanned: dict) -> list:
        return [request["url"].removeprefix("https://api.github.com") for request in scanned["requests"]]

    def test_a_users_pages_leave_out_forks_and_archived_ones(self):
        for output, extra in (([], {}), (["-d", "reports"], SIGNED_IN), (["--json"], SIGNED_IN)):
            with self.subTest(output=output, signed_in=bool(extra)):
                scanned = self.listed("--user", "your-user", *output, answers=[FULL_PAGE, page(CLEAN)], extra=extra)
                self.assertEqual(scanned["status"], 0)
                self.assertEqual(self.urls(scanned), [f"/users/your-user/repos?per_page=100&page={number}&type=all"
                                                      for number in (1, 2)])
        self.assertIn("Scanning 2 GitHub repositories (user your-user, via GH_SECURITY_TOKEN).", scanned["stderr"])

    def test_forks_and_archived_ones_are_kept_as_the_config_asks(self):
        for kept in ({"include_forks": True}, {"include_archived": True}, {"include_forks": True, "include_archived": True}):
            with self.subTest(kept=kept):
                self.listed("--user", "your-user", "--config", self.config(kept), answers=[page(USER_REPO, FORKED, ARCHIVED)])

    def test_organizations_and_users_together(self):
        self.assertEqual(self.listed("--org", "your-org", answers=[page(CLEAN, INFECTED)])["status"], 1)
        scanned = self.listed("--org", "your-org", "--user", "your-user", "-d", "reports",
                              answers=[page(USER_REPO), page(CLEAN, INFECTED)])
        self.assertEqual(self.urls(scanned), ["/users/your-user/repos?per_page=100&page=1&type=all",
                                              "/orgs/your-org/repos?per_page=100&page=1&type=all"])
        self.assertIn("(user your-user; org your-org, via anonymous)", scanned["stderr"])

    def test_a_user_beside_named_repositories(self):
        scanned = self.listed("--user", "your-user", "your-org/infected-repo", "your-org/clean-repo",
                              answers=[page(USER_REPO, CLEAN)])
        self.assertIn("Scanning 3 GitHub repositories (user your-user; 2 named repo(s), via anonymous).", scanned["stderr"])

    def test_the_accounts_the_config_names(self):
        named = self.config({"users": ["your-user"], "orgs": ["your-org"]})
        for extra in ({}, SIGNED_IN):
            with self.subTest(signed_in=bool(extra)):
                scanned = self.listed("--remote", "--config", named, answers=[page(USER_REPO), page(INFECTED)], extra=extra)
                self.assertIn("(configured targets, via", scanned["stderr"])
        scanned = self.listed("--remote", "--config", named, answers=[page(), page(), page(USER_REPO)], extra=SIGNED_IN)
        self.assertEqual(self.urls(scanned)[-1], "/user/repos?per_page=100&page=1&affiliation=owner")

    def test_the_signed_in_users_own_repositories(self):
        scanned = self.listed("--remote", "-d", "reports", answers=[page(USER_REPO, FORKED)], extra=SIGNED_IN)
        self.assertIn("Scanning 1 GitHub repository (your own repos, via GH_SECURITY_TOKEN).", scanned["stderr"])
        self.assertIn(["authorization", f"Bearer {TOKEN}"], scanned["requests"][0]["headers"])

    @unittest.skipIf(OPENSSL is None, "the App's key is made with openssl")
    def test_an_app_installations_repositories(self):
        key = self.root / "app-key.pem"
        subprocess.run([OPENSSL, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(key)],
                       check=True, capture_output=True)
        app = {"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": key.read_text(encoding="ascii"), "GH_APP_INSTALLATION_ID": "42"}
        minted = {"status": 201, "body": json.dumps({"token": "-".join(["fake", "minted"]), "expires_at": "2030-01-01T00:00:00Z"})}
        installation = {"status": 200, "body": json.dumps({"total_count": 3, "repositories": [USER_REPO, FORKED, ARCHIVED]})}
        caches = [mock.patch.dict(cache, clear=True) for cache in (github_app._cache, github_app._token_perms, github_app._owner_installation)]
        with mock.patch.object(github_app, "time") as clock, caches[0], caches[1], caches[2]:
            clock.time.return_value = float(NOW[0] // 1_000_000)
            scanned = self.listed("--remote", answers=[minted, installation], extra=app)
        self.assertEqual(self.urls(scanned), ["/app/installations/42/access_tokens", "/installation/repositories?per_page=100&page=1"])
        self.assertIn("Scanning 2 GitHub repositories (your own repos, via github-app).", scanned["stderr"])

    def test_a_listing_that_fails(self):
        for argv, answers in ((["--user", "your-user"], [{"status": 500, "body": "boom"}]),
                              (["--org", "your-org"], [{"status": 404, "body": "{\"message\": \"Not Found\"}"}]),
                              (["--user", "your-user", "--json"], [{"status": 403, "body": "denied"}]),
                              (["--user", "your-user"], [FULL_PAGE, {"status": 502, "body": "gateway"}]),
                              (["--remote"], [{"status": 401, "body": "Bad credentials"}])):
            with self.subTest(argv=argv):
                scanned = self.listed(*argv, answers=answers, extra=SIGNED_IN)
                self.assertIn("GitHub API error: ", scanned["stderr"])

    def test_an_account_with_no_repositories(self):
        scanned = self.listed("--user", "your-user", answers=[page()])
        self.assertIn("No GitHub repositories resolved.", scanned["stderr"])

    def test_an_answer_that_is_no_list_is_named(self):
        for argv, body in ((["--org", "your-org", "--json"], ""), (["--user", "your-user"], "{\"message\": \"odd\"}")):
            with self.subTest(argv=argv):
                named, seen = "GitHub API request failed: GitHub did not return a list of repositories\n", []
                def without_the_line(stderr):
                    seen.append(stderr.count(named))
                    return stderr.replace(named, "")
                self.both(*argv, extra=self.git_setup, answers=[{"status": 200, "body": body}], normalise=without_the_line)
                self.assertEqual(seen, [0, 1])

    def test_nothing_named_nothing_configured_and_signed_out(self):
        for argv in (["--remote"], ["--remote", "--config", self.config({"include_forks": True})], ["--remote", "--json"]):
            with self.subTest(argv=argv):
                scanned = self.listed(*argv, answers=[])
                self.assertEqual((scanned["status"], scanned["requests"]), (0, []))
                self.assertIn("No GitHub repositories resolved.", scanned["stderr"])


if __name__ == "__main__":
    unittest.main()
