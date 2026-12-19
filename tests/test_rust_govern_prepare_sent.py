"""The Rust `saw govern prepare` answers a command the stand-in sends for what it names, and replays a
merge commit signed by the operator's own signer, exactly as main's does, for twin folders."""
import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path

from tests.support.govern_prepare_twins import GovernPrepareTwins, FAKE_SSH

_SENT_FOR_WHAT_IT_NAMES = [
    ["push", "origin", "main"], ["push", "../seed", "main"], ["push", "../absent", "main"],
    ["push", "https://example.invalid/your-org/your-repo.git", "main"],
    ["push", "--receive-pack=git-receive-pack", "https://example.invalid/your-org/your-repo.git", "main"],
    ["push", "--rec", "git-receive-pack", "origin", "main"], ["push", "--no-such-option", "origin"],
    ["ls-remote", "origin"], ["ls-remote", "../absent"], ["ls-remote", "https://example.invalid/your-org/your-repo.git"],
    ["ls-remote", "--upload-pack=git-upload-pack", "origin"], ["diff", "--output=out.txt", "HEAD"],
    ["config", "core.hooksPath", "hooks"], ["config", "set", "core.fsmonitor", "hooks/watch"],
    ["config", "user.name", "Someone"], ["config", "--get", "user.name"], ["config", "--edit"],
    ["config", "receive.denyCurrentBranch", "updateInstead"],
    ["remote", "add", "other", "https://example.invalid/your-org/your-repo.git"],
    ["remote", "add", "-f", "other", "https://example.invalid/your-org/your-repo.git"], ["remote", "update"],
    ["init", "--template=templates", "new-project"], ["init", "--templ", "templates", "new-project"],
    ["init", "new-project"], ["-c", "init.templateDir=templates", "init", "new-project"],
    ["maintenance", "run", "--task=gc"], ["maintenance", "run", "--task", "prefetch"], ["maintenance", "run"],
    ["maintenance", "run", "--auto"], ["maintenance", "start"], ["maintenance", "register"],
]


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class GovernPrepareSendsAndSignsAsMainDoes(GovernPrepareTwins):

    def test_a_command_sent_for_what_it_names(self):
        answers = self.same_for_each({"b.txt": "two\n"}, _SENT_FOR_WHAT_IT_NAMES, extra=["--brings-no-files"],
                                     folder={"hooks/pre-commit": "true\n", "templates/hooks/post-checkout": "true\n"})
        reasons = {" ".join(args): answer["document"].get("reason") for args, answer in zip(_SENT_FOR_WHAT_IT_NAMES, answers)}
        self.assertEqual(len(set(reasons.values())), 14, reasons)

        def prefetching(twin):
            twin.git(twin.repo, "config", "maintenance.prefetch.enabled", "true")
        self.same_for_each({"b.txt": "two\n"}, [["maintenance", "run"]], extra=["--brings-no-files"], before=prefetching)

    def signing_twins(self) -> tuple:
        """Return twins whose open folder diverged from its ssh remote and signs commits with an ssh
        key, its own settings naming a signer program the operator's do not."""
        signer = shutil.which("ssh-keygen")
        if signer is None:
            self.skipTest("ssh-keygen is not installed")
        mains, rusts = self.twins({"b.txt": "two\n"})
        key = mains.root.parent / "signer" / "key"
        key.parent.mkdir()
        subprocess.run([signer, "-q", "-t", "ed25519", "-N", "", "-C", "saw-test", "-f", str(key)], check=True,
                       env={"PATH": os.environ.get("PATH", ""), "HOME": str(mains.root / "home")}, capture_output=True)
        for twin in (mains, rusts):
            twin.write(twin.root, {"bin/fake-ssh": FAKE_SSH})
            (twin.root / "bin" / "fake-ssh").chmod(0o755)
            twin.env["GIT_SSH_COMMAND"] = str(twin.root / "bin" / "fake-ssh")
            twin.git(twin.repo, "remote", "set-url", "origin", f"ssh://localhost{twin.root / 'origin.git'}")
            twin.write(twin.repo, {"c.txt": "three\n", "sign.sh": f"#!/bin/sh\ntouch '{twin.root}/repo-signer-ran'\nexit 1\n"})
            (twin.repo / "sign.sh").chmod(0o755)
            twin.git(twin.repo, "add", "c.txt")
            twin.git(twin.repo, "commit", "-qm", "local")
            for setting, value in (("user.name", "Operator"), ("user.email", "operator@example.invalid"),
                                   ("gpg.format", "ssh"), ("user.signingkey", str(key)),
                                   ("commit.gpgsign", "true"), ("gpg.ssh.program", str(twin.repo / "sign.sh"))):
                twin.git(twin.repo, "config", setting, value)
            (twin.root / "home" / ".gitconfig").write_text(f"[gpg \"ssh\"]\n\tprogram = {signer}\n", encoding="utf-8")
        return mains, rusts

    def test_a_pull_that_makes_a_merge_commit_is_signed_by_the_operator_s_signer(self):
        mains, rusts = self.signing_twins()
        answers = [twin.prepare(program, ["pull", "--no-rebase"], [])
                   for twin, program in ((mains, self.main), (rusts, self.saw))]
        states = [json.loads((twin.into / "state.json").read_text()) for twin in (mains, rusts)]
        main, rust = (self.with_its_own_commits_named(twin, answer, state)
                      for twin, answer, state in zip((mains, rusts), answers, states))
        self.assertEqual(rust, main)
        self.assertEqual((main["exit"], main["state"]["releasable"]), (0, True), main)
        for twin, state in zip((mains, rusts), states):
            body = subprocess.run(["git", "cat-file", "commit", state["moved_to"]], cwd=self.holding_repository(twin),
                                  check=True, capture_output=True,
                                  env={"PATH": os.environ.get("PATH", ""), "HOME": str(twin.root / "home"),
                                       "GIT_CONFIG_NOSYSTEM": "1"}).stdout.decode()
            self.assertIn("gpgsig -----BEGIN SSH SIGNATURE-----", body)
            self.assertIn("Merge branch 'main'", body)
            self.assertFalse((twin.root / "repo-signer-ran").exists())

    @staticmethod
    def with_its_own_commits_named(twin, answer: dict, state: dict) -> dict:
        written = json.dumps(answer).replace(state["moved_to"], "<merge>").replace(state["files_after"], "<files-after>")
        fetched = bytes.fromhex(state["fetch_head"]).decode().replace(str(twin.root), "<root>")
        return json.loads(written.replace(state["fetch_head"], json.dumps(fetched)[1:-1]))

    @staticmethod
    def holding_repository(twin) -> Path:
        return next(path.parent for path in sorted(twin.into.rglob("HEAD")) if (path.parent / "objects").is_dir())


if __name__ == "__main__":
    unittest.main()
