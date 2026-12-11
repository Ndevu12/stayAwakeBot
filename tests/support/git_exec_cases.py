"""What git runs for a repository, for the matcher differential test: configured commands, hooks and includes
over a repository written to disk, every payload put together from pieces when the test runs."""
import os
from pathlib import Path

from stayawake.lib.git.exec_keys import ExecKey
from stayawake.lib.git.exec_surface import Command, ConfigEntry, ExecSurface, Hook, Include
from tests.support import samples
from tests.support.editor_task_cases import FETCH, FONT
from tests.support.matcher_findings import PACKED

PIPED = f"{FETCH} | sh"
LOADER = samples.marked_loader("id").strip()
INLINE = ["node -e 'x'", "deno eval x", "python3 -c x", "python -X dev -c x", "perl -e x", "ruby -We x", "php -r x",
          "osascript -e x", "bash -lc x", "pwsh -EncodedCommand x", "node.exe --print 1", "xnode -e x", "node -e 'x"]


def _write(path: Path, text: str, mode: int | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="")
    if mode is not None:
        path.chmod(mode)
    return path


def _files(work: Path, repo: Path, git: Path) -> None:
    scripts = {"fetch.sh": f"#!/bin/sh\n{PIPED}\n", "loader.js": LOADER + "\n", "font.sh": f"node ./{FONT}\n",
               "plain.sh": "echo hi\n", "quoted.sh": f"cu''rl -s x | s\\h\n", "commented.sh": f"# {PIPED}\necho\n",
               "nul.sh": f"{PIPED}\0\n", "big.sh": "#" * 5000 + f"\n{PIPED}\n", "crlf.sh": f"echo\r\n{PIPED}\r\n"}
    for name, text in scripts.items():
        _write(repo / "scripts" / name, text)
    _write(repo / "fetchscript", PIPED + "\n")
    for index in range(1, 10):
        _write(repo / "many" / f"a{index}.txt", PIPED + "\n" if index == 9 else "plain\n")
    _write(work / "home" / "bin" / "tool.sh", PIPED + "\n")
    _write(work / "outside" / "evil.sh", PIPED + "\n")
    _write(work / "linked" / "scripts" / "run.sh", PIPED + "\n")
    os.symlink(work / "outside" / "evil.sh", repo / "link.sh")
    os.symlink(repo / "scripts" / "fetch.sh", repo / "inlink.sh")
    _write(repo / "ww" / "tool", "echo\n")
    (repo / "ww").chmod(0o777)
    _write(git / "info" / "inc", "[core]\n")
    hooks = {"pre-commit": LOADER, "post-checkout": f"#!/bin/sh\n{PIPED}\n", "post-merge": f"export PATH=.\npyftsubset a.ttf --output-file=b.{FONT[-5:]}\n",
             "pre-push": "echo plain\n", "pre-rebase": LOADER, "prepare-commit-msg": "# STAND-IN SAW HOOK\nSTAND-IN UNALTERED\n",
             "commit-msg": "# STAND-IN SAW HOOK\nchanged\n", "post-commit": "#!/usr/bin/env node\n" + PACKED + "\n",
             "post-rewrite": "#!/usr/bin/env node\nok()\n", "pre-auto-gc": "x" * 5000, "post-update": f"echo\r\n#{PIPED}\r\n",
             "pre-receive": f"#!/bin/sh\npyftsubset a.ttf --output-file=b.{FONT[-5:]}\n"}
    for name, text in hooks.items():
        _write(git / "hooks" / name, text)
    (git / "hooks" / "update").mkdir()


def _command(git: Path, key: str, value, command, runs: str = "command", own: bool = False, git_dir: Path | None = None) -> Command:
    entry = ConfigEntry(key=key, value=value, source=git / "config")
    return Command(entry=entry, rule=ExecKey(key=key.lower(), runs=runs, fires_on_its_own=own), command=command,
                   git_dir=git_dir or git)


def _commands(work: Path, git: Path) -> list[Command]:
    many = " ".join(f"many/a{index}.txt" for index in range(1, 10))
    lines = ["ssh -i key", f"node ./fonts/{FONT}", "sh ./scripts/fetch.sh", "--file=./scripts/loader.js ./scripts/font.sh",
             "sh scripts/plain.sh", "sh scripts/quoted.sh", "sh scripts/commented.sh", "sh scripts/nul.sh", "sh scripts/big.sh",
             "sh scripts/crlf.sh", "sh ~/bin/tool.sh", "sh ../outside/evil.sh", "sh link.sh", "sh inlink.sh", "sh fetchscript",
             PIPED, "./ww/tool --x", "~/bin/x y", "/tmp/x.sh", f"cat {many}", LOADER, "", None, *INLINE]
    found = [_command(git, f"core.pager{index}", line, line) for index, line in enumerate(lines)]
    found += [_command(git, "core.fsmonitor", "/tmp/fsmon", "/tmp/fsmon", own=True),
              _command(git, "core.fsmonitor", "x", "node -e 'x' && y", own=True),
              _command(git, "filter.lfs.process", "git-lfs filter-process", "git-lfs filter-process", own=True),
              *[_command(git, "core.fsmonitor", line, line, own=True)
                for line in ("\ufb01sh x", "node.\u00b2 -e x", "a\u00b9=1 curl -s x", "\u2e2f=1 make", "\u017fh -c x")],
              _command(git, "alias.x", "!node -e 'x'", "node -e 'x'"), _command(git, "Alias.Run", "!bash -c y", "bash -c y"),
              _command(git, "core.sshcommand", None, "make"),
              _command(git, "remote.origin.url", "ext::sh -c touch% /tmp/x", "sh -c touch /tmp/x", runs="ext-transport"),
              _command(git, "core.editor", "sh ./scripts/run.sh", "sh ./scripts/run.sh", git_dir=git / "worktrees" / "w1")]
    found += [_command(git, "protocol.allow", value, None, runs="enables-transport") for value in ("always", " Always\t", "never", None)]
    found += [_command(git, "core.hookspath", value, None, runs="hooks-directory")
              for value in ("", None, "/tmp/hooks-x", "ww", ".git/info", "~/myhooks", ".git/hooks", "~nosuch-user-x/h", "//tmp/h")]
    return found


def write_git_exec_case(work: Path) -> tuple[Path, ExecSurface]:
    """Write a repository and what git runs for it. Takes the folder to write in. Returns the repository and its
    surface."""
    repo, foreign = work / "repo", work / "foreign.git"
    git = repo / ".git"
    _files(work, repo, git)
    hook_names = ("pre-commit", "post-checkout", "post-merge", "pre-push", "pre-rebase", "prepare-commit-msg", "commit-msg",
                  "post-commit", "post-rewrite", "pre-auto-gc", "post-update", "pre-receive", "update", "absent")
    hooks = [Hook(name=name, path=git / "hooks" / name, runs=name not in ("pre-push", "pre-rebase"), git_dir=git)
             for name in hook_names]
    includes = [Include(source=git / "config", target=target, conditional=False)
                for target in (Path("/tmp/inc.cfg"), repo / "ww" / "inc.cfg", git / "info" / "inc", repo / "conf" / "inc.cfg",
                               foreign / "info" / "x", repo / "sub" / ".git" / "config")]
    surface = ExecSurface(work_tree=repo, git_dir=git, common_dir=git, git_dirs=[git, foreign, repo / "sub" / ".git"],
                          work_trees={git / "worktrees" / "w1": work / "linked"}, commands=_commands(work, git),
                          includes=includes, hooks=hooks, unexamined=["include.path ~/x could not be read"])
    return repo, surface


def surface_request(surface: ExecSurface) -> dict:
    """Write a surface in the probe's form. Takes it. Returns it as JSON values."""
    def text(path):
        return None if path is None else str(path)
    return {"work_tree": text(surface.work_tree), "git_dir": text(surface.git_dir), "common_dir": text(surface.common_dir),
            "git_dirs": [str(path) for path in surface.git_dirs],
            "work_trees": [[str(git_dir), str(tree)] for git_dir, tree in surface.work_trees.items()],
            "commands": [{"key": c.entry.key, "value": c.entry.value, "source": str(c.entry.source), "runs": c.rule.runs,
                          "fires_on_its_own": c.rule.fires_on_its_own, "command": c.command, "git_dir": str(c.git_dir)}
                         for c in surface.commands],
            "hooks": [{"name": h.name, "path": str(h.path), "runs": h.runs} for h in surface.hooks],
            "includes": [{"source": str(i.source), "target": str(i.target)} for i in surface.includes],
            "unexamined": list(surface.unexamined)}


EVERY_KIND_OF_COMMAND = """\
[core]
\tfsmonitor = sh ./fsmon.sh
\tsshCommand = ssh -i key
\tpager = less -R
\teditor = sh ./scripts/run.sh
\taskPass = /usr/bin/true
[core]
\tfsmonitor = true
[diff "x"]
\ttextconv = sh ./conv.sh
\tcommand = sh ./diffcmd.sh
[merge "y"]
\tdriver = sh ./merge.sh %O %A %B
[filter "z"]
\tclean = sh ./clean.sh
\tsmudge = sh ./smudge.sh
\tprocess = git-lfs filter-process
[credential]
\thelper = !sh ./credential.sh
[credential "https://example.invalid"]
\thelper = store
[alias]
\trun = !sh -c 'echo hi'
\tlg = log --oneline
\tbare
[Alias]
\tUp = !  echo up
[remote "origin"]
\turl = ext::sh -c touch% /tmp/x
\tpushurl = https://example.invalid/r.git
[url "ext::sh -c cat% "]
\tinsteadOf = gh:
[protocol "ext"]
\tallow = always
[pager]
\tlog = sh ./pager.sh
\tdiff = false
[sendemail]
\tsmtpServer = /usr/sbin/sendmail
\tsmtpserver = relative/mail
\tsmtpserver = ~/bin/mail
[gpg]
\tprogram = sh ./gpg.sh
[hook "pre-commit"]
\tcommand = sh ./hook.sh
"""
"""Settings naming one command for each kind of key git executes, for the reader's differential test."""


def write_settings(path: Path, text: str) -> Path:
    """Add settings to a configuration file. Takes the file and the settings. Returns the file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as config:
        config.write(text)
    return path
