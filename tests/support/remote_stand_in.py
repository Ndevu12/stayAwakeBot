"""Serves GitHub repositories from this machine for a remote scan case, signed out. The git config of the case's
test home rewrites every GitHub address, with or without a token's user name, to an ssh address on a stand-in
host, and a stand-in ssh command serves the clone from a repository under the case's folder. The home is named
with the isolation prefix and `GIT_CONFIG_GLOBAL` names its git config: main's worker processes keep both."""
import os
from unittest import mock

from tests.support import samples
from tests.support.isolation import PREFIX

# Variables that can give either side a GitHub sign-in: none may reach a test.
SIGN_IN_PREFIXES = ("GH_", "GITHUB_")
STAND_IN_SSH = ("#!/bin/sh\n"
                "# Serves a clone from this machine: the host is ignored, the path asked for is served.\n"
                "eval \"exec git upload-pack ${2#git-upload-pack }\"\n")
# The GitHub addresses a clone may use: anonymous, with a token's user name, and ssh.
GITHUB_ADDRESSES = ("https://github.com/", "https://x-access-token@github.com/", "git@github.com:")


class GithubServedHere:
    """Sets `home`, `out`, `kept_home`, `served` and `git_setup` for a case of a `GitSandbox` test, with every
    sign-in variable removed."""

    def setUp(self):
        super().setUp()
        signed_out = mock.patch.dict(os.environ)
        signed_out.start()
        self.addCleanup(signed_out.stop)
        for name in [name for name in os.environ if name.startswith(SIGN_IN_PREFIXES)]:
            del os.environ[name]
        self.home = self.owned(self.root / f"{PREFIX}case")
        self.out = self.owned(self.root / "out")
        self.kept_home = self.home / ".local" / "state" / "saw" / "reports"
        self.served = self.owned(self.root / "served")
        ssh = self.owned(self.root / "bin" / "stand-in-ssh")
        ssh.parent.mkdir()
        ssh.write_text(STAND_IN_SSH)
        ssh.chmod(0o755)
        self.home.mkdir()
        settings = self.home / ".gitconfig"
        rewrites = "".join(f"\tinsteadOf = {address}\n" for address in GITHUB_ADDRESSES)
        settings.write_text(f"[url \"ssh://stand-in-host{self.served}/\"]\n{rewrites}[ssh]\n\tvariant = simple\n")
        self.git_setup = {"GIT_CONFIG_GLOBAL": str(settings), "GIT_SSH_COMMAND": str(ssh)}

    def serve(self, slug: str, infected: bool = False) -> None:
        """Serve a repository by its `owner/name`: a clean script, or an infected project."""
        repository = self.new_repo(f"served/{slug}.git")
        if infected:
            samples.write_infected_project(repository / "app")
        else:
            self.write(repository, "index.js", "console.log('hello');\n")
        self.commit(repository, "files")
