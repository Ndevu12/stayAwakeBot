# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

**What belongs in an entry.** An entry describes what someone *using* a release observes: new or
changed behaviour, flags, compatibility, and fixes they would notice. It does not describe internal
implementation — module layout, refactors, detector or rule internals, thresholds, the inputs an
analysis keys on, coverage gaps, or release-pipeline mechanics. A change with no user-visible effect
does not get an entry. For a security fix, state that the fix shipped and what it means for the
reader, not the mechanism or the weakness it closed.

## [Unreleased]

### Added

- `saw scan` reports a file identical to a payload file found in a real compromise as infected, and names it when it is only in the repository's history.
- `saw audit` names the container storage and the mounted drives on the machine beside its result, with the command to scan a drive.
- `saw audit` looks for a worm's staged files in every temporary folder the accounts on a machine share, including the one kept past a restart.
- On macOS, `saw audit` reports an application holding JavaScript whose signed files differ from what its publisher signed, and names the files.
- `saw audit` also checks the code an application ships packed in its archive and the extensions an editor loads.
- `saw scan` lists under **Weaknesses** a provider or package registry token, private key, mail app password, login token in a test plan or signing secret committed in a repository, and application code that writes a credential to a log, each with its file and line and never its value.
- `saw scan` lists a repository's weak CI workflow settings under **Weaknesses**: actions not pinned to a commit, a personal token for GitHub's registry, a secret handed to `setup-java` or baked into an image, a checkout token left on disk in a workflow outsiders can start, no limit on what the token can do, and an image published from a pull request.
- `saw scan` lists a repository's weak container settings under **Weaknesses**: a credential kept in a Dockerfile's build arguments or environment or passed as a Compose build argument, a credential written out in a Compose service's environment or a Kubernetes container's env, an image or Kubernetes container that runs as root, a privileged container or one that can gain privileges, keeps every capability or has no seccomp profile, and an image named by a tag that can change.
- `saw scan --base` tells a finding in a commit that only another branch holds from one the change brings: it says `in history this checkout does not hold`, and `--json` marks it `outside_checked_out_history`.
- `saw scan --history` reads a GitHub repository you name whole: every branch, tag and earlier commit, and the head of every pull request, a version a later push hid from its branch included.
- `saw scan` reports as infected, in the current version and in history, more hidden code that loads a payload, including in start-up files and files posing as fonts, and a script that hides changes inside an earlier commit and force-pushes them.
- `saw investigate --org NAME` or `--user NAME` copies a compromised account's repositories and push logs from GitHub, analyses them on this machine and writes the incident, clean-up, indicator and timeline reports; `--from` analyses collected evidence again, offline.

### Changed

- A credential committed as a configuration default is listed under a new **Weaknesses** heading, and as `weaknesses` in `--json` and SARIF, and no longer makes a repository suspicious.
- When saw's git holds a command that writes a file, such as `git bundle create <file>` or `git archive -o <file>`, the reason now says to have git write it to standard output instead, which runs as typed.

- Every command that checks dependencies against the advisory data starts sooner and needs far less memory. The data is loaded once for a run and takes about 115 MB; it took about 550 MB for each repository scanned at the same time.
- A warning about the advisory data is given once for a run. It was repeated when several repositories were scanned at the same time.

### Fixed

- `saw scan <folder>` of a folder that holds only repositories lists those alone again and ends with their verdict. It showed the folder itself as `ERROR` and called the scan incomplete.
- `saw scan 'q*l'` scans the folder of that name also when another folder the name matches cannot be opened. It was left out of the result.
- `saw fix --progress=jsonl` writes its progress events again and keeps the text for people off that stream. A run that stops early says why there.
- `saw fix` shows what it scans while it scans. It was silent until the first repository was done.
- A known payload that a merge brings in is reported as confirmed however many files the merge brings in with it.
- `SAW_HOOK_TIMEOUT=0` gives the hooks git runs after a checkout, merge or rewrite no time limit again, so they scan in full instead of saying at once that nothing was fully scanned.
- A `.gitignore` whose environment section lists other environment files but no longer ignores `.env` itself is now reported.
- GitHub accounts under `targets` in the wrong shape are now named as a setting to correct, and no repository is listed from them.
- On Windows, `saw scan` without a target scans your home folder. It said the folder does not exist and scanned nothing.
- On Windows, saw keeps its own files in your home folder. Hooks, advisory data, full reports and the GitHub App sign-in went into a `Users` folder inside the folder you ran saw in. If you find such a folder in a project, do not commit it, and look for files saw set aside for you before you remove it. Then run `saw hook install`, `saw db update` and `saw auth app register` again for the ones you use.
- On Windows, `~\Projects` names a folder in your home folder, as `~/Projects` does.
- On Windows, an empty entry on PATH no longer brings a warning with every command.
- saw shows its work live in a terminal again, in every command that fell silent with the Rust version. `saw scan`, `saw db`, `saw hook`, `saw discard` and the checks after a clone and before a push turn a spinner beside what they work on. `saw scan` of a single repository also says how many files it reads. `saw db`, `saw hook`, `saw fix`, `saw discard` and the check before a push write their reports out word by word. `saw fix` follows `--stream`.

## [1.3.0] - 2026-12-30

### Added
- `saw audit` checks npm's own client in every Node.js version installed here, the way it checks an application's
  own JavaScript. When the client looks modified, the audit says not to run npm until you have compared it with
  npm's published copy or reinstalled Node.js. Every npm command runs what was added to it.

### Changed
- `saw audit` reports a project installed in a folder Node loads global modules from as a staging finding. Node
  keeps global modules there directly, and the audit counted that folder only as a weak indicator.

### Fixed
- The check before a push, `saw scan --history` and `saw fix amend` find a payload that a link opens through a folder
  your repository stores in two spellings, such as `Tools/` and `tools/`. They called it clean, and a checkout on
  macOS or Windows opens it.
- `saw watch` starts the new program after an upgrade from a Python release. The service kept starting the old
  program, which 1.x no longer installs, and running `saw watch` again did not repair it. `saw watch status` now
  says so and names `saw watch` to repair it.

## [1.2.2] - 2026-12-29

### Changed
- **Only the latest release is supported.** `SECURITY.md` names 1.2.2 as the supported version, and versions
  below it are not supported or maintained and get no fixes.

### Fixed
- `saw fix` takes a payload out of a file of your own in your checkout, such as `app.config.js`, and keeps the
  lines you wrote. It repaired the file only on its branch and said your checkout was not clean, and your next build
  ran the payload.
- `saw fix amend` keeps a link in your commits when the file it opens is only in your staged changes, and cleans
  that file the way `saw fix` does. It took the link out of every commit and force-updated your branches for it.
- `saw fix` and `saw fix amend` name an infected file your last commit stores when only a link of your own opens
  it, also once the file is gone from your disk. They said your checkout was clean, and restoring the file brought
  the payload back.

## [1.2.1] - 2026-12-28

### Fixed
- A link such as `.vscode/tasks.json` that goes in and out of a folder that is not there yet, such as `node_modules`, is
  followed like after the install. A payload behind it is found by `saw scan` and by the check before a push, and
  `saw fix` takes it out. Both called the repository clean until the folder was there.
- `saw fix` takes a staged link such as `.vscode/tasks.json` out of your staged changes when it opens an infected file
  that your last commit already stores. It said "your checkout is clean", and the next commit infected every clone.
- `saw fix amend` names a settings file of your own that your last commit opens through a link in another letter case,
  as it does through a direct link. It took the file out of your history without asking.
- `saw fix amend` repairs each version of a file in a folder your `exclude_dirs` setting leaves out on its own. When one
  version could not be repaired, it left every version in your history and counted each finding as a file.

## [1.2.0] - 2026-12-26

### Added
- `saw govern install`, `status` and `uninstall` work on Windows: new cmd, PowerShell, Windows Terminal and Git Bash
  windows check incoming updates to git and gh. Where a git installed for every account comes first in cmd and
  PowerShell, saw says new terminals do not check updates yet and what to move.

### Fixed
- On macOS a program saw starts ends when its own output ends. It could wait for another program started at the same moment, up to its time limit.
- `saw db update` runs at the same moment wait for each other. An ecosystem that one of them had saved could be missing
  from the advisory database afterwards, and a scan during an update could say the database failed its check.
- After you upgrade saw on macOS or Linux, `saw watch` and the saw your editor keeps open go on with the new program by
  themselves. `saw audit` called them critical, and `saw watch` kept the old release until your next login.
- `saw-mcp --version` names the release, as `saw --version` does.
- An unchanged file whose name is not UTF-8 no longer counts as changed. When a branch saw had moved had to go back, such
  a file could stop it.
- Under `saw govern`, a merge, rebase, cherry-pick, revert, stash or pull names the author and committer exported in
  the environment, as git does. It named the one in git's settings, and stopped when none was set there.
- `saw fix amend` repairs your history also when the name of a file is not valid UTF-8. It stopped before when an older
  version of the infected file was clean, and it left the file in the history when you chose to remove it. Beside a file
  with a name that looks the same, it could take out the other file and leave the infected one. When a merge infected the
  file, you get the clean version back.
- In `saw scan --json`, the `related_paths` of a merge keep each name whole, as `path` does.
- saw runs no program it finds on PATH in the folder it runs in or a folder in it, unless that folder holds the
  system's own programs, and under `saw govern` none in the folder a git command runs in or acts on. It ran one there.
  saw names a PATH entry that is no absolute folder.
- Under `saw govern`, the git of a check and of an apply runs hooks from saw's lasting empty hooks folder. It used a
  folder that saw removed when the run ended.
- Under `saw govern`, git works when `HOME` is not set and when your home folder is itself a git repository. saw could make
  a folder named `~` in the folder you were in, and could refuse later commands there.
- Under `saw govern`, a command in a repository whose settings include a file each program finds in a place of its
  own is refused. git ran it.
- `saw govern` holds an update that changes your own git settings file, when that file lies in the folder or your
  `.gitconfig` is a link to it. It names the file, and you let the update in once you have checked it.
- `saw govern` holds an update that brings a hook into your folder through a link: a linked hooks folder that the
  update points elsewhere or replaces, and a hook that is itself a link to a file the update changes.
- `saw fix` names each submodule the default branch records with a payload, and the command that repairs it. It said
  the branch was clean, and a new clone was infected again.
- An infected file your commits reach through a link, or through a linked folder such as `.vscode`, is
  found by the check before a push, `saw scan --history` and `saw fix amend`, also when a later commit
  deleted it. `saw fix amend` repairs the file itself and keeps the link.
- `saw auth app register --no-browser` shows each address to open in a browser, where it showed
  none. `saw fix amend` says a repository has no GitHub remote, or that you are not signed in to
  GitHub with the commands that sign you in.
- Under `saw govern`, a script of your own named `git` or `gh` that runs git or gh by name ends and
  reaches the real one. It ran again and again.
- The hook reports an infected file in a submodule when a tool opens it from the repository around it, through a link
  such as a linked `.vscode` folder or in a submodule that is the `.vscode` folder itself. A clone with
  `--recurse-submodules` stayed silent about it.
- When a `.vscode` or `.claude` folder is a link to another folder of the repository, a scan of the repository, the hook
  after a pull and `saw fix` treat its files like those in the folder itself. An infected file behind the link is
  reported, and `saw fix` repairs the file where it is and keeps the link.
- `saw scan .vscode` on such a link, on a file in it, or from inside it judges the files by the name an editor opens. An
  infected file there is reported.
- `saw scan` of a bare repository finds what a scan of a checkout finds: a payload that a link such as
  `.vscode/tasks.json` opens, and a merge that adds code of its own. It called such a repository clean. With
  `--branches`, a link to a folder of your project named `hooks` or `config` is no longer reported there.
- `saw scan --history` no longer calls an editor setting and a hidden task a payload when no commit held the two
  together.
- When `.vscode/tasks.json` is itself a link to an infected file of your repository, `saw fix` repairs that file and keeps
  the link. Where the file is not in your commits, saw removes the link, names the file that is still on your disk and
  no longer calls the checkout clean. A link to a file your allowlist accepts stays.
- `saw fix` finds and repairs a payload in `main` behind a link by a whole path, such as `.vscode` leading to
  `/home/you/project/tools/vscode`. It called `main` clean when you ran it from a branch without the link.
- `saw fix` names the files that are still in your checkout when it runs without a terminal, and in `--json`. It repairs
  editor settings that `.vscode/settings.json` links to under another file name.
- When you deleted or replaced a link such as `.vscode/tasks.json` and did not commit that, `saw fix` names the infected
  file the link led to and says that your history still carries it. It called the checkout clean.
- `saw fix` takes an infected file out of your staged changes when only a staged link such as `.vscode/tasks.json` opens
  it, also after you deleted the link or the file from the disk. It called the checkout clean, and your next commit
  stored the payload.
- `saw govern status` names the git or gh your shell runs when it is another one than saw's, and says how to turn the
  check on. It said "on". A new shell puts saw's folder first again when another one came before it.
- After `saw fix` removes a folder such as `dist` that holds a payload, it no longer says the payload is still in your
  checkout. A staged copy of it leaves the staged changes too.
- `saw fix` tells you when your commits still hold the payload of a file it left in your checkout, and which command takes it
  out. `saw fix --json` said `"history_holds_payload": false`.
- Under `saw govern`, a script named `git` that empties its environment, one that starts `gh` before git, and a built
  program of your own named `git` that runs the next git all reach the real git too. They ran again and again.
- The help of `saw scan`, `saw fix`, `saw discard` and `saw guard` names the config they use when you give none: the one
  you installed saw's hooks with. It named `config/security.yml` instead.
- Code that gives Node's `require` to the global object under its own name is left alone with spaces inside the brackets
  too. saw called it a confirmed payload.
- A `.gitignore` whose environment section ignores `.env` after two or more blank lines, or by `/.env`, `**/.env` or
  `*.env`, no longer gets the note that it may not ignore your environment file.
- Under `saw govern`, `git --version`, `git --exec-path` and `git` alone print what git prints, with no warning about the
  folder's settings, and `git --help` runs. `git -p` without a command no longer starts a pager the repository chose.

## [1.1.0] - 2026-12-26

### Added
- Each `saw scan` and `saw audit` you type adds a line to a run history in your state folder, with
  its verdict, the names of the options you gave and how long it took, and never a path or an option
  value. `SAW_NO_HISTORY=1` turns it off.

### Changed
- Under `saw govern`, `git bundle create -`, which writes the bundle to standard output, runs as
  typed, as `git archive` without `-o` does. A bundle written to a file is still left undone with
  the reason.

### Fixed
- `saw scan --history` and the check before a push confirm a payload made of two files, an editor
  setting and the hidden task beside it, also when a merge brings the two together. The check
  before a push confirms it when the remote already has one of them, and when one of them is clean
  again before you push.
- In a terminal `saw govern install` covers, a gh command that brings in files, such as
  `gh pr checkout`, is checked. saw reported it as an update that cannot be checked.
- When the check of a push runs out of time, the next push finishes it. saw kept nothing of what was left, so a later push
  could be called clean while earlier commits had never been judged.
- A branch a governed command creates, such as `git switch -c name --track origin/name` or `gh pr checkout`,
  keeps the upstream it was given when that upstream is a remote the folder already has.
- `saw fix amend` keeps your own `.vscode/settings.json` when a merge first brought it and malware
  came into the tasks file beside it later. The file was taken out of the history before.
- `saw fix amend` takes the automatic tasks line out of settings beside a link to an infected tasks
  file, keeps it on a branch that never held malware, and names a tag that still holds an infected
  commit.
- On Windows, once you have used git through `saw govern` in a terminal run as administrator, git works in an ordinary
  terminal too. saw refused it there, saying its own empty hooks folder belongs to someone else.
- `saw govern install` keeps every line of your `.zshrc`, `.bashrc` and `.profile`. It erased a file
  that is not UTF-8. If you ran it with 1.0.0 or 1.0.1, check these files.
- `saw govern install` turns the check on for every new bash, zsh and sh terminal. In a home folder without the file your
  shell reads, such as `.zshrc` on a new Mac, it said "on for new shells" while no terminal was checked. Run it again to be
  covered.

## [1.0.1] - 2026-12-25

### Fixed
- The container image holds saw alone. The Python packages it installed from before saw became a Rust
  program, which saw never used, are no longer in it.

## [1.0.0] - 2026-12-25

### Added
- Governed git no longer stops on a file name that is not text: such a command runs with its exact name when saw is not checking it, and is refused with a message when saw is.
- When what `saw watch` has recorded cannot be read, `saw watch status`, `saw audit` and the shell reminder say so, and no longer report the watcher as in place.
- The Rust build runs `saw fix amend`, on the repository you are in or with `--remote owner/repo`: it replaces the past commits that carry a payload, force-updates each branch they sat on, sets a protected branch's history aside on its own branch, puts your branches back when a push is refused, and names what still reaches the old commits.
- The Rust build runs `saw fix` and `saw discard` as before. `saw fix` prepares the fix on a local branch, or opens a pull request with `--pr`, on your repositories or across GitHub ones, and asks its questions on a terminal or, with `--ask=jsonl`, to a program reading one JSON line per question. `saw discard` deletes the fix branches `saw fix` left, locally and on the origin, closes their pull requests with `--pr`, and keeps a branch you have checked out.
- When `SAW_REAL_GIT` or `SAW_REAL_GH` names saw's own stand-in, saw says so and runs the git or gh on PATH instead.
- After a squash merge, the post-merge hook checks the working tree, so a payload the merge brings in is reported even when the commit it sits on was already checked clean.
- On the Rust build, `saw` takes a path whose name is not UTF-8, as a target, a `--config` or a report's place.
- `saw hook install` and `saw hook status` name each repository saw's hooks do not reach, with the command or setting to change.
- A clone or pull that another program makes with no terminal is still checked, and reports only what it finds.
- The Rust build runs `saw doctor` and all of `saw auth`, registering a new GitHub App included, with the same report as before.
- The Rust build runs `saw intro`, `saw capabilities`, `saw completion`, `saw search` and `saw serve`.
- On the Rust build, `saw completion` completes `fix` and `discard`, and `saw capabilities` lists `saw fix`'s JSON document and questions.
- The Rust build checks what a push sends before it leaves the machine, with the same report and record as before.
- Governed git now reaches every repository a git command does: a submodule whose git folder sits in its
  parent's tree, the tree `core.worktree` names, each linked worktree's own settings, and a bare repository
  git accepts. The programs their settings start run only once kept with `saw govern trust`. A push to
  a repository on this machine runs that repository's programs only once it is kept too.
- The Rust build runs `saw govern trust`: it shows the programs a repository's own git settings start,
  asks whether to keep them, and keeps or forgets them in the same words and record as before. Settings
  kept for a repository cover only the hooks git runs for the command: a command run from outside the
  repository's working tree runs without them. Settings git takes from a file inside a repository, a
  dotfiles repository included, are kept like the repository's own: the programs they start, a
  credential helper included, run only once you keep them with `saw govern trust`. The settings of a
  repository's submodules count with it.
- The Rust build checks a governed update with `saw govern prepare`: it holds, asks about or readies
  the update in the same words and with the same records as before.
- The Rust build writes a checked update into the folder with `saw govern apply`, answers
  `saw govern verdict`, carries in a merge or rebase that stops for conflicts, and puts the folder back
  with `saw govern restore`, as before.
- The Rust build runs `saw mcp` itself: an editor's agent gets the same answers as before, with no
  separate program to install beside `saw`.
- The Rust build reminds you before every command but `saw watch` when the watcher has found something
  you still need to deal with, in the same words as before.
- The Rust build of `saw hook run` judges the whole repository after a clone, a pull, a branch switch or a
  rebase, and reports a payload the commit already held, with main's words.
- Once a repository is judged clean, the Rust build's `saw hook run` reads only the files changed and the
  merges made since that commit.
- The Rust build's `saw hook run` answers once per git command: the same event run twice gives its first
  outcome, and a warning never names again a finding the command already showed.
- The Rust build runs `saw hook status`, printing main's report or its `--json` document.
- The Rust build runs `saw hook install` and `saw hook uninstall`, writing the hooks, settings and records
  main writes and printing main's report, and for install its `--json` document.
- The Rust build runs `saw hook repair`, putting saw's hooks back as main does and printing main's report or
  its `--json` document.
- The Rust build runs `saw govern classify`, with `--json` and `--serve`, answering every command line as main does.
- The Rust build carries saw's git stand-in, which checks git and gh commands before they run as main's does,
  and finds the real git even when another stand-in comes first on PATH.
- In a terminal whose prompt runs git, such as your editor's, the Rust build's git stand-in tells you once
  that a folder's git settings did not run, not on every prompt, and tells you again the next day or when
  they change. Where its message goes elsewhere than a terminal, it still says so every time.
- The Rust build runs `saw govern install`, `status`, `uninstall` and `let-in`, and after an update is let in
  the stand-in says in one line what became of it.
- The Rust build's `saw hook run` first brings the repository's saw hooks up to date, as main's does.
- The Rust build's `saw harden` puts saw's git hooks in place as main does, and says when a hook was
  changed or the `saw` the hooks call is gone.
- `saw db status --json` prints the advisory database's health for a program to read: its snapshot,
  age, counts and integrity, a verdict, and the command to run when it needs updating. `saw db update
  --json` prints what an update did: each ecosystem's counts or error, the snapshot written, a
  verdict, and the command to retry.
- `saw guard check` and `saw guard drift` report on each repository's worm gate in the rebuilt saw,
  and drift opens, refreshes and closes its tracking issue as before. Both also work through a GitHub App,
  each repository with its own token.
- The Rust build runs `saw guard setup`: it installs, repairs or updates a repository's SAW Guard gate
  in the working tree, or opens the pull request that does with `--pr` or `--remote`.
- The Rust build of `saw audit` runs every host check and ends with the rotation-safety verdict, as
  text or `--json`; `--verify` content-checks what a finding points to.
- In the Rust build, `saw audit` judges running code, the globally installed packages and the
  folders `--verify` reads with the signatures of the config saw's hooks were installed with, your
  own signature database included.

### Changed
- Installing saw now installs the Rust build of the `saw` command, with `saw-mcp` beside it for editors.
- In the Rust build, `saw watch`, `saw watch stop` and `saw watch status` work as before: the
  watcher stops only code saw has identified and tells you through the system's notifications and
  its daily report. After each pass it keeps the editor and agent
  controls in place; run `saw harden` to keep the rest in place.
- `saw harden --take-back --ide` now runs in the single `saw` program; the editor settings it
  puts back, the ones it leaves for `saw audit`, and what it prints are the same as before.
- `saw harden` and `saw harden --take-back` now run in the single `saw` program: they place and
  take back the host controls, the editor controls and the AI agent controls as before, and print
  the same report. They also stop live code found running, asking for your password where only an
  administrator can stop it, put `saw watch` in place or take it back, and mark what `saw watch`
  found as dealt with. saw's git hooks are not part of this build yet. When `saw watch`'s item is
  unreadable, `saw harden --take-back` leaves it in place and says so.
- The guidance saw gives AI agents, in `AGENTS.md` and through `saw mcp`, now tells them to keep a
  merge commit to the merge and its conflict resolution, and to make any other change in its own
  commit after it, so their merges are not reported as forged.
- On the Rust build, saw refuses a config you name with `-c` that holds a key it does not know, such as a misspelled or misplaced
  one, and names the key and where it belongs. The hooks name such a key in the config you installed them with, and use the rest.

### Removed
- The `stayawake-health-check` uptime monitor is no longer installed, and the scheduled workflow
  that ran it is gone. `saw doctor` no longer checks for it, and its `--json` document no longer has
  `health_scripts_installed`.
- Installing saw no longer installs a Python package or any Python dependency. The `stayawake`
  command is now the same program as `saw`.

### Fixed
- When `saw harden` cannot place a control, it now says why, instead of sending you to `saw audit`, which could not
  show it and pointed back to `saw harden`.
- `saw scan` confirms code that decodes an address from an environment value, fetches it and runs what comes back,
  however its names are spelled, in the files checked out and with `--history`, and the check before a push stops it.
  A decoded credential sent along with a request stays clean.
- A payload that shows only when two files are read together, such as an editor setting that lets tasks run beside a task
  that hides itself, is confirmed in every version a commit held the two side by side, also after one of them changed later.
  The check before a push reports it as a worm, and `saw scan --history` names the file still stored with the payload.
- `saw audit` counts a git hook an earlier saw installed, unchanged, as saw's own, so it no longer reports saw's hooks as an unattributed autorun foothold after an upgrade, nor asks you to hold off rotating credentials because of them.
- On the Rust build, the branch `saw fix` saves your uncommitted work on leaves out a file whose place on a disk that ignores
  letter case holds exactly the text git has for another name, such as `package.json` in the place of `Package.json`. It saved
  that text as a change of yours. An edit you made there is still saved.
- On the Rust build, saw's git hooks report a payload in a file that another one hides on a disk that ignores letter case, such as
  `Tool.js` beside `tool.js`, also in a repository you use through `git --git-dir` or `core.worktree`.
- `saw fix` names a suspicious finding that only your checkout has, in a file you have not committed or in a
  submodule, and no longer calls the repository or your checkout clean.
- The `alerts:` section is gone from the shipped `config/security.yml`: it never had an effect. The Rust build says so for a
  config that still has it. `saw scan --alert` sends alerts, and the environment says where they go.
- On the Rust build, a checkout or pull whose scan runs out of time warns you once, after one wait. You waited and were warned twice.
- On the Rust build, saw's git stand-in runs the real git also when the stand-in was copied under the name `git`, as on
  Windows. Such a copy started itself without end.
- `saw scan <folder>` on the Rust build judges the files in the folder that no repository in it holds, beside those
  repositories, where it said clean without reading them. A run with no folder named still scans every repository under
  your home folder.
- `saw scan` on the Rust build judges a folder-open task, Claude Code's settings and a package manifest whose names the
  repository spells in other letter case, such as `.VSCODE/tasks.json`, since a disk that ignores letter case hands them to
  the tool that opens them. `saw fix` acts on the name the repository has.
- `saw scan` on the Rust build reports a known malicious package declared in a manifest or lockfile whose name is in
  other letter case, such as `Package.json`, where it said clean. `saw fix` takes the package out of that manifest under
  the name the repository has.
- `saw scan` on the Rust build reports a malicious package installed in a folder whose name is `node_modules` in other
  letter case, such as `Node_Modules/`, where it said clean. `saw fix` then says the checkout is not clean and gives the
  command that removes the package.
- `saw scan` on the Rust build leaves the `.git` folder of a sparse checkout with a staged file as it found it, where
  it added objects there.
- `saw scan --base` and the other commands that work in folders of their own on the Rust build remove those folders
  when a repository holds a very long path, where they stayed in the temporary folder, and name any of them still there
  when the run ends.
- On the Rust build, saw's git hooks judge what arrives in a repository you use through `git --git-dir`, as with dotfiles,
  through `core.worktree`, or in a folder you name with `--work-tree`, where they said nothing. The first arrival there has every
  file the repository tracks checked, so a payload that was there before is reported too. A hook whose time limit ran out before
  it began also says so now.
- On the Rust build, `git config --list`, `git var -l` and the other commands that print settings, run through saw's git, no longer
  start a pager the repository chose. Your own pager still runs, and `saw govern classify` names the pager to use.
- On the Rust build, `git help <topic>` run through saw's git opens the manual with `man` in a repository whose settings name
  their own manual viewer, where it could run the git command the manual is about.
- On the Rust build, `git bundle create` run through saw's git says it writes a file saw does not check, as `git archive -o`
  does, and `saw govern classify` gives that reason too, where both said only that the command cannot be checked.
- `saw guard check` and `saw guard drift` on the Rust build write the names they take from a repository or from GitHub
  with each control character as a space, on the terminal and in the drift issue, so such a name cannot clear the screen,
  retitle the window or hide a line of the report.
- On the Rust build, saw's git hooks, `saw scan` and `saw fix` leave out the config you named at `saw hook install` in the
  repository that holds it and in its submodules, also when you name that repository with `--remote`, and say so: it is judged
  with saw's own settings, and no `exclude_dirs` or `targets` in that config leaves it out. A config you name with `-c` is used
  wherever it lies. `saw hook install` tells you when the config you name is inside
  a repository. A config kept outside, or in a repository of its own, applies everywhere else as before.
- On the Rust build, the hooks scan with saw's own settings when the config you named at `saw hook install` is gone, and
  tell you so. With a config that cannot be read, they say the repository or the push is not known to be clean.
- On the Rust build, a clean `git clone` at a terminal says "scanned clean" whatever the size of the repository, and the
  hook does not scan the same commit again. After a checkout, merge or rebase it scans every file git wrote,
  in a folder your `exclude_dirs` setting leaves out too.
- `saw scan --branches` also judges the files of every branch your clone holds, each as if it were checked out. Each finding
  names the branches that have it and counts in the verdict. A branch that cannot be read is listed, and the result is then
  not clean.
- `saw scan . --base refs/remotes/origin/main` says of each finding whether the base already has it or the change brings it, also
  in `--json` as `pre_existing`, so a pull request check can stop only what the pull request brings. The verdict stays that of
  the whole repository.
- `saw scan <path>` on the Rust build says that a part of the path is a file and not a folder, where it said this account
  cannot open it.
- In `--json`, a finding's `also_reads` names every other file the finding comes from, such as the tasks file beside an editor
  setting. `saw scan --base` counts the finding as brought by the change when the change edits one of them.
- saw has a harmless test marker, a line of text that every scan reports as an infection, for a team that rehearses its
  response. `--json` marks its finding with `"test": true`, and `saw fix` leaves it where it is. The new page
  "Rehearse your response" shows how to use it.
- `saw scan` lists the findings your allowlist accepts, apart from the others and out of the verdict, and
  names the entries that matched nothing. An entry can give a `reason`, which the report shows. `--json`
  holds them as `accepted` and `unused_allowlist_rules`.
- The container image holds git and curl, so `saw db update` works in it and `saw scan` reads a repository you mount to the
  end and gives a verdict.
- Where git is not installed, saw says so.
- `saw fix --pr` on the Rust build fetches the branch you name with `--branch`, and uses your sign-in for a private
  repository. When the fetch fails it says so and the run is not done. A local branch or tag of yours named like
  `origin/main` is no longer taken for the one on GitHub, so its commits are not pushed with the fix.
- `saw fix` on the Rust build prepares its fix on your default branch when that branch's name holds a slash, such as
  `release/2.0`, and when you run it in a linked worktree.
- The gate `saw guard setup` writes on the Rust build works with SAW Guard v0.3.0 and installs saw from the hash lock of
  that release. For a gate you already have, it updates the SAW Guard steps of all your workflows and takes out the
  `version` and `pr-comment` inputs, which fail or do nothing there. Your own jobs and settings in those files stay.
- `saw guard setup --pr` and `--remote` on the Rust build stop when the branch the pull request goes to cannot be
  fetched from GitHub, and fetch it with your sign-in when the repository is private.
- `saw guard setup` on the Rust build changes nothing in a repository with a workflow file it cannot open, and names
  the file. When GitHub gives only part of the list of your repositories, it says so and tells you to run it again.
- `saw guard setup --ref <tag>` on the Rust build says that SAW Guard has no such release when GitHub has none by that
  name, and that GitHub could not be read when it gave no answer, where it said you might be offline and to pass `--ref`.
- `saw guard check` and `saw guard setup` on the Rust build no longer say that a gate on SAW Guard v0.3.0 reports nowhere
  when it comments on pull requests, and `setup` keeps such a gate as you wrote it.
- `saw guard check` and `saw guard drift` on the Rust build compare every SAW Guard step of a repository with the latest
  release, not only the one that gates changes, and name each that is unpinned or outdated.
- `saw fix` no longer deletes a folder named `Build`, `Dist` or `Out` on a disk that ignores letter case, as on macOS and Windows. It clears `build`, `dist` and `out`, by these exact names.
- Under governed git, a repository's settings no longer start a program when two filters' names differ only in letter
  case, when a submodule's folder name begins with a line break, or when they include a file through a path that leads
  each process to its own folder.
- `saw scan` no longer calls a repository clean without reading all of it when git cannot list the files it holds, for
  example when its index is damaged; the result is not verified.
- On the Rust build, `saw guard check -f` and `saw guard drift` fail and say so when a gate could not be compared with
  the latest release, and `saw guard drift` no longer closes its issue then. `saw audit -f` fails when your git
  credential file could not be read.
- `saw guard check` on the Rust build shows when the saw version a gate pins is outdated or is not a release number.
- `saw guard check` on the Rust build names a gate that starts on neither a pull request nor a push, such as one that runs
  on a schedule alone, and says what to add to its workflow. `check -f` fails for it.
- On the Rust build, `saw guard check` and `saw guard drift` name a workflow or a repository list that could not be
  read, and `check -f` and `drift` fail then. Neither calls such a repository unprotected, and `drift` closes no issue
  for it. `saw guard check` and `saw audit --repo` say when your sign-in has no access to a branch's protection, where
  they said the branch has none.
- `saw guard` on the Rust build reads a workflow on GitHub whose name holds an accent or a space, and `saw guard drift`
  passes a protected repository whose issues are switched off.
- `saw guard drift` on the Rust build says why GitHub refused to open an issue and what to do.
- On the Rust build, `saw scan`, `saw fix` and `saw discard` across GitHub repositories say so and do not end clean when
  GitHub's list of your repositories ended early or was refused.
- `saw fix` on the Rust build clears installed packages, caches and lockfiles, and changes settings, only in their own
  place. What a link in your repository leads to stays, and a package cache left for that reason is named.
- `saw discard --branch` on the Rust build keeps a branch that holds commits of yours, also one named like saw's own, and names it
  with the command that deletes it. saw's fix branches are deleted as before.
- `saw discard` on the Rust build no longer ends well when a branch could not be deleted, a pull request could not be
  closed, or GitHub gave no answer. It names a pull request that is still open. `saw fix` and `saw discard` also fail for a
  path that does not exist, and when they stop for want of a sign-in.
- `saw fix` on the Rust build names a committed payload, lockfile, installed package or old copy it finds behind a link in
  your checkout, and does not call the checkout clean while a committed payload can be read through one. It names a
  payload it removes because a link led to it, and takes out a broken link you chose to remove.
- When two names in your repository differ only in letter case, as `Guide.md` and `guide.md` do, and your disk takes them
  for one, the Rust build checks both files and names the one your folder does not show, also when you name one folder or one
  file, and in a submodule or another repository inside yours. `saw fix` changes only the files it names, and takes a payload
  out under its own name. When git cannot read the list of your files, `saw scan` says so there and checks those of your last commit.
- `saw fix` on the Rust build leaves its fix branch as it is when you have it checked out, and keeps a commit you made on it while the fix ran.
- `saw fix` on the Rust build prepares its fix on your default branch when that branch's name holds a slash, such as
  `release/2.0`, and when you run it in a linked worktree.
- `saw fix` on the Rust build cleans a payload your repository commits under `dist/`, `build/` or `node_modules/`, and no
  longer calls a branch that holds one clean.
- `saw fix` on the Rust build saves a link you put in place of a folder as that link, on the branch it saves your
  uncommitted work to.
- `saw scan --json` and `--sarif` on the Rust build name a folder whose name is not UTF-8 exactly, instead of with a
  replacement character that other folders could share.
- `saw fix` on the Rust build no longer calls a branch clean when your `exclude_dirs` setting leaves a folder out, and names the folder. A partial fix says which of the files with a payload its branch removes.
- `saw fix` on the Rust build takes payloads out of the folders your configuration excludes, as it does in the rest
  of your checkout, and checks the finished fix as it will be once pushed.
- On the Rust build, saw reads a repository's whole history when its git settings show it in another text encoding,
  follow renames, or name an order file that is gone.
- `saw fix` on the Rust build no longer slows down with every file in a repository.
- `saw fix` on the Rust build no longer slows down on a file with thousands of equal lines.
- `saw fix` on the Rust build cleans a checkout that holds an empty build folder, and one whose path holds a `*`.
- `saw fix` on the Rust build saves your uncommitted work, and `saw fix amend` keeps each commit's author and finds your
  signing key, when your environment names an author or a committer.
- `saw fix --branch` on the Rust build works for a branch with a very long name, and `saw discard --branch` finds the fix
  branch it made.
- `saw fix amend` on the Rust build keeps each commit's author exactly as recorded, also a name in another encoding, an empty name
  and a very old date, and saves your uncommitted work under your name when it is not UTF-8.
- `saw fix amend` on the Rust build takes out whole a settings file, or any other file with a payload, that one infected
  merge alone brought into your repository. A file any branch or other commit had is still repaired in place.
- `saw fix --pr` on the Rust build pushes its fix, prepared from the latest commit of your default branch on
  GitHub, and writes or deletes nothing outside the folder it
  prepares the fix in.
- `saw fix` on the Rust build works in a repository that uses a split index together with a sparse checkout.
- `saw fix` on the Rust build commits only the files it changed. A payload whose file name is not UTF-8 is now removed from
  the fix branch too.
- `saw fix` on the Rust build asks about two folders separately when their names differ only in a character your terminal
  cannot show.
- `saw fix` on the Rust build reports a link committed at `.saw/rollback` as `saw scan` does, and leaves what a repository
  commits there on the fix branch.
- `saw fix amend` on the Rust build keeps your own file when a malware file it takes out has the same content, and names
  every path and branch where that content is still kept.
- On Windows, the Rust build checks installed packages as on every other system: `saw scan` finds a
  folder holding only a text file clean, and `saw audit` reads the global install tree.
- `saw db update` on the Rust build keeps the database you had when it stops part-way. Before, scans went without the
  advisories of every ecosystem it had already updated until you ran it again.
- `saw db update -e npm` on the Rust build keeps the advisories of every other ecosystem you had. Before, scans went
  without them and did not say so.
- `saw fix --pr` on the Rust build pushes over SSH when GitHub refuses it over HTTPS. When neither works it gives
  GitHub's own reason, and asks you to sign in again when your sign-in was refused.
- `saw fix`, `saw fix amend` and `saw discard` on the Rust build act on GitHub when your origin's address leads there, and no
  longer when a folder or another host only has `github.com` in its path. An SSH address with a port now works too.
- `saw fix`, `saw fix amend` and `saw discard` on the Rust build work in a clone whose origin uses a short name of your own
  for GitHub: one from your SSH settings, such as `git@github.com-work:acme/app.git`, or one from your git settings, such as
  `gh:acme/app`. A name from SSH settings with a `Match` or `Include` line still counts as no GitHub origin, as ssh
  can run a command while it reads one.
- saw now judges every file a repository commits, including committed `dist/`, `build/` and `node_modules/` folders, at scan, clone, pull, push and history; build output git ignores is still left out.
- `saw fix` on the Rust build no longer deletes the files a sparse checkout leaves out on the branch it saves your
  uncommitted work to. A merge in progress is saved with its changes to those files.
- A scan of several repositories on the Rust build lists one that holds only files an earlier cleanup left as `RESIDUE`, no
  longer as `clean`.
- `saw scan` names each manifest that gives no exact version for a dependency, with its path, also beside one with a
  lockfile, and a `requirements.txt` with a range. It said nothing before once another project could be read.
- `saw scan` checks the packages of a `requirements.txt` that lists hashes, as `pip-compile --generate-hashes` writes it.
- On the Rust build, `saw scan` names a lockfile that cannot be read, such as one with a merge conflict left in it, and tells you
  to create it again. It no longer asks you to commit a lockfile that is already there.
- On the Rust build, git run through saw's stand-in starts in exactly the folder saw checked and finds
  the same repository there: a folder link changed while saw checks a command no longer makes git act
  on another repository and start its programs. Just before git starts, saw asks git again where the
  command lands and refuses it when the repository is not the one it checked, a repository appearing
  where it found none included, and when it cannot hold the folder of a command that runs settings
  you kept. A git alias is read once, with the settings the command itself gives, and git runs the
  command it stands for, so changing an alias while saw checks it no longer changes what runs. A
  repository's alias that gives git options before its command, or one that cannot be read for
  certain, counts as starting a program: it is turned off unless you kept the repository's settings.
- The Rust build removes the `saw-run-…` folder that a run ended by Ctrl+C or a signal left in your temporary folder, on Linux, macOS and Windows, when saw next runs.
- On Linux, macOS and Windows, the next run of the Rust build also removes the folder of a network request or a `saw db update` that was
  stopped part-way.
- On Windows, the Rust build's git stand-in works in a terminal run as administrator. It refused commands there, saying saw's own
  empty hooks folder belongs to someone else.
- On the Rust build, the check of an incoming update asks for a lockfile only when the update leaves the project without one.
- On the Rust build, a git hook and a governed update always scan the folder they are for, whatever its path holds and
  whatever repository is around it.
- `saw fix amend` on the Rust build keeps the files a sparse checkout leaves out of the folder left out. `git status` showed
  those it had cleaned as deleted.
- The Rust build's `saw scan --history` of a large repository no longer runs the system out of memory when
  your temporary folder is kept in memory: it copies the repository's objects to saw's cache on disk instead,
  and the next scan removes a copy that a stopped scan left there.
- Every `saw` command on the Rust build, and every git hook it runs in, removes its working folder from your temporary
  folder when it ends. It leaves the permissions of every other folder as they are.
- The Rust build's `saw scan --history` no longer changes the timestamps of a repository's object files when
  it stores some objects more than once: it checks that every copy holds the same object and copies the store.
- On the Rust build, git run through saw starts no program from a settings file whose name is not UTF-8. It could before, when a repository's own settings included one.
- The Rust build's history scan now catches a worm payload a merge writes into a file it renames, or
  into a file that one side held as a submodule or a symbolic link, which `saw scan --history` on main
  reports clean.
- A scanned repository can no longer make the git commands saw runs start a program the repository names.
- The Rust build's hooks leave your global git settings file untouched when nothing in it would change.
- `saw fix` and `saw fix amend` on the Rust build keep a file marked `skip-worktree` or `assume-unchanged` in git marked so when
  they clean it. When the file on disk then differs from what git holds, the mark goes and `git status` shows the file.
- A relative `signatures_path` in your config is now read from the config's own folder, never from
  the folder saw scans.
- When `saw scan --deadline` stops a target part way, the target is judged on what the scan had
  already found, beside the deadline error, so a finding made before the cut is no longer dropped.
- `saw fix amend` on the Rust build takes an infected settings file out of a past merge also when you later put a link, or
  another version of the file, at its path. The infected lines stayed in the merge, and the report did not name them.
- `saw fix amend` on the Rust build repairs a settings file when a copy of it lies elsewhere in the history, and names the
  copy for you to review. It refused before.
- `saw fix amend` on the Rust build takes the line that lets tasks run out of a settings file in every commit that has it beside an
  infected tasks file, also when the same file comes again later or is the one you have now. One such commit could keep the line.
- `saw fix amend` on the Rust build keeps that line in your own settings, in the commits where your tasks file is clean.
- The credential audit no longer advises removing a cached GitHub token that git may still use.
- The live-code check reports a running process it could not examine on its own and still checks
  every other process, and it finds a program gone from disk that runs with no arguments or hides them.
- The host audit and `saw db update` now honour an environment variable whose value is not valid
  UTF-8, as they honour any other value, and read a variable set twice from its first entry.
- A scan no longer reads as clean when git would wait on a repository's settings and saw skips it:
  each git command it did not run is listed as a gap, and the files on disk are still checked.
- A merge commit flagged for adding code of its own now says whether it added lines to files a side
  already had or brought in new files. (#2081)
- A history scan no longer changes the timestamps of the scanned repository's object files.
- A history scan reports an object the repository stores that git refuses as part of a known SHA-1 collision attack.
- In the Rust build, a merge commit is judged the same way whatever its file names, accented or not UTF-8 included. A
  conflict resolution that writes a line none of the conflict's versions holds, or edits lines git merged cleanly, is
  flagged for review.
- In the Rust build, `saw scan --history` reports each commit that wrote a known payload, at the payload's own severity,
  even when a later commit removed it. Run `saw fix amend` to take it out.
- In the Rust build, a history scan checks every readable file of a merge, and names each file it could only partly
  read, so that merge stays unverified.
- Under governed git, a command that reaches another repository on this machine no longer starts that repository's
  programs when it is a partial clone, when its address is a `file://` address, or when your settings rewrite the
  address. Name such a repository by its whole folder, and keep its settings with `saw govern trust`.

## [0.20.1] - 2026-12-08

### Fixed
- A governed merge, rebase or pull now follows the merge and rebase settings in your configuration
  and the folder's, as git does: `merge.ff`, `merge.autoStash` and `rebase.autoStash`,
  `merge.conflictStyle`, `rebase.updateRefs`, `rebase.rebaseMerges`, `rebase.forkPoint`,
  `rebase.backend`, `merge.log`, `merge.renames` and `merge.directoryRenames`. A rebase leaves a
  branch another worktree has checked out where it is, as git does, and any other governed command
  that would move such a branch asks you first.
- Under governed git, `git bundle verify`, `git bundle list-heads` and a `git archive` that writes to
  the output now run without a terminal, as other commands that bring no files do. `saw govern
  classify` answers each command as the stand-in decides it, and gives the reason for one it cannot
  check, such as `git worktree add` or `git bundle create`.

## [0.20.0] - 2026-12-07

### Added
- When nothing could be fixed and confirmed findings need a person, `saw fix --pr --json` now says
  so: `cause` is `needs-manual-review` on the `issue` record, and `blocked_by` names what a person
  must handle, `history` for a forged merge commit and `file` for a file to remove or restore by
  hand.
- `saw scan --json` says when each finding went in: `went_in` gives the commit, its date, and
  whether that commit is the finding's own, the one that added the text it matched, the last to
  write its line, or the last to change a file it reads. A finding saw reads across two files, such as a package script an editor task
  runs, names the other in `also_reads`. (#2114)

### Security
- `saw scan` is hardened against the repository it scans. Upgrade if you scan repositories you
  do not trust, locally or in CI.
- `saw mcp` is hardened against the project your editor has open. Upgrade if you open projects
  you do not trust.
- saw is hardened further against the folder it runs in, on every system. When `PATH`,
  `PYTHONPATH`, `PYTHONHOME`, `PYTHONUSERBASE` or `PYTHONPYCACHEPREFIX` names that folder, saw now
  says so; use absolute folders outside it.
- saw's git hooks and its git stand-in are hardened against the folder git runs in. After
  upgrading, run `saw hook repair`. The stand-in uses `SAW_BIN`, `SAW_REAL_GIT` and `SAW_REAL_GH`
  only when they hold a full path, and says when one does not.

### Fixed
- A pnpm 12 install no longer reports its locked packages as off the lockfile (`ghost-package`).
  saw now reads every YAML document of a `pnpm-lock.yaml`, so the dependency advisory audit covers
  those projects again, and a package bundled inside a locked parent counts as the parent's own when
  the parent's lockfile entry names it. (#2082)
- `saw scan --pager` writes the report to the terminal itself when the pager is killed or closes
  without reading it, instead of losing it. Quitting the pager, after reading all of the report
  or part of it, writes nothing more.
- `saw fix` lists a forged merge commit once for manual review, and its count of confirmed
  findings counts each such commit once.
- A finding in a commit names the branches that carry it, in the report and as `refs` in
  `saw scan --json`. When only saw's own fix branches carry it, the report says so and gives the
  `saw discard --branch` command to run once the base branch is clean. `saw fix --pr` names a fix
  branch it pushed without a pull request, or an earlier one it passed over, with the same step.
- `saw scan` no longer reads as complete when a repository has more merge commits than it checks;
  it says how many it left unchecked. `saw fix` and `saw fix amend` still remove what they confirm
  there, then name those merges and leave the repository for review.
- Governed git no longer asks to run a command as typed when git leaves a merge, cherry-pick,
  revert or rebase in progress, such as `git merge --no-commit`, `git cherry-pick -n`,
  `git merge --squash` or one that stops for conflicts. saw checks the update and leaves the folder
  as git would, with the next git command to run. When git refuses a command, such as
  `git merge --ff-only` that cannot fast-forward, saw shows git's own message before asking whether
  to run it as typed.
- A governed `git pull` now leaves the folder as git's own pull does: `--no-commit`, `--squash`,
  `--no-ff`, merge strategies and their options, `--signoff` and the merge message all take
  effect, it follows `pull.rebase` and `pull.ff` from your global settings too, and it stops where
  git stops. A pull that would also set the branch's upstream or update submodules asks you
  first, and so does any governed command whose settings name a merge strategy git does not
  include, and a merge or pull when merge options are set for a branch or your configuration
  chooses its merge strategy. A pull reads numbers in its settings exactly as git does.

## [0.19.0] - 2026-11-27

### Added
- The record your editor reads about a `saw govern` check now carries, for a held update, what the
  terminal shows: the findings, the command and the folder it ran in, the next steps, and whether
  `saw govern let-in` reviews it. `saw capabilities` lists `govern.status.held_details`.
- `saw capabilities --json` names where `saw-git-standin` is installed, in `programs.git_standin`.
- `saw govern classify --serve` answers one command per line of JSON on stdin, each as `saw govern
  classify --json` answers it, without starting saw for every command. `saw capabilities` lists
  `govern.classify.serve`.
- saw's git stand-in, `saw-git-standin`, now ships on Windows, so an editor can put it in front of
  git there as on macOS and Linux. `saw govern install` does not cover Windows terminals yet.
- An editor can answer saw's git stand-in when git runs with no terminal, such as a pull from its
  Git view: it names a folder in `SAW_GOVERN_QUESTIONS`, and saw writes each question there and
  waits a bounded time for the answer, to run a command that cannot be checked or to let in an
  update saw held. With no answer the folder stays as it is. `saw capabilities` lists `govern.questions`.

### Changed
- `saw govern classify` answers faster, most of all in a repository with many worktrees. Its
  answers are the same.

## [0.18.3] - 2026-11-27

### Fixed
- saw's Windows build compiles again: the guard that runs git without the folder's own programs is
  built on the systems its stand-in runs on.

## [0.18.2] - 2026-11-27

### Added
- `saw govern trust` keeps the programs a repository's own git settings start, such as its hooks or
  a git-crypt filter, after asking you in a terminal; `--forget` stops keeping them.

### Fixed
- saw's git stand-in runs a git command it does not check, such as `git status` or `git commit`,
  with the programs a repository's own git settings start only once you keep them, and without them
  until then.
- `saw govern classify` gives a `git config` command that reads its settings from a blob the same
  settings as any other git command it does not check, so a fetch git makes for that blob starts none
  of the folder's programs.

## [0.18.1] - 2026-11-27

### Fixed
- `saw govern classify` and `saw govern prepare` find the repository a command acts on when the
  environment saw runs in names it, such as an inherited `GIT_DIR`.

## [0.18.0] - 2026-11-27

### Fixed
- `saw govern` checks every file an update rewrites, also one rewritten with the same size in the
  same second it prepared the check.

### Added
- `saw govern apply --expect <state_id>` brings in exactly the update its own `prepare` checked, one
  saw run at a time per holding directory, and `--json` names what happened in `outcome`. `saw govern
  verdict` says where a folder is after an apply that did not finish.
- `saw govern classify --json` says how saw reads a git or gh command line: whether it could be
  read, its subcommand after aliases, the folder it acts on and whether saw checks it before it
  runs, exactly as saw's git stand-in decides.
- `saw govern classify --json` also says how to run a git command it does not check so that no
  program the folder's own git settings name starts, in `run_with`, while your own identity,
  signing, hooks, credential helpers and transports keep working. `saw capabilities` names it as
  `govern.classify.run_with`.
- An allowlist entry can name a `commit` by its full id in place of `path_glob`, and then accepts
  that signature's finding in that one commit only. A shortened id is refused.

### Fixed
- `saw govern` never deletes a folder named as its holding directory: it refuses one inside any git
  repository or holding files it did not put there, and clears only what it put there.
- `saw govern` asks before a `git grep` that opens the files it finds in a program (`-O` or
  `--open-files-in-pager`).
- `saw govern` asks before a `git push` or `git ls-remote` that names a program to run, however the
  option is shortened, or that reaches a repository on this machine.
- saw's git stand-in runs a command directly only when its options, read as git reads them, name no
  program to run, no file to write, no fetch and no repository on this machine, however they are
  shortened. A `git push` or `git ls-remote` runs directly only when every address git names for it,
  from the command or from the remote it would use, is a network address. A command with an option git does not take, or a shortened option that could mean more
  than one, goes to saw first. Options that start a program you set up,
  such as signing or your diff tool, still run directly.
- `saw govern classify` names the git command a line runs when an alias shares that command's name,
  as git ignores such an alias.
- saw keeps its records of what it checked and let in only outside every git repository. When it
  cannot, every check starts over: saw says so once on such a run, and `saw doctor` and `saw govern
  status` say what to change.
- `saw govern verdict` answers `let-in` only for a tree whose submodule links saw let in before, so
  an update that brings a new submodule link is not counted as one saw let in.
- A governed `git fetch --append` adds to `FETCH_HEAD` as git does, instead of replacing what it held.
- In a terminal `saw govern install` covers, an update saw holds where there is no one to ask, such
  as in a shell an agent runs, can now be let in: run `saw govern let-in` in a terminal, and saw
  checks the same command again and asks you. The command it printed before could not let it in.

## [0.17.7] - 2026-11-26

### Fixed
- On Windows, a scan of a folder finds an editor task that runs a package.json script carrying a
  payload, as it does on macOS and Linux.
- `saw govern` checks every file an update brings, including names that differ only in case and
  paths too long to read the usual way.
- After a pull, merge, checkout or rebase, saw's git hook checks every file it brought, including
  names that differ only in case and paths too long to read the usual way.
- `saw govern` checks each file exactly as it will be written into your folder. A command that has
  git run other programs, such as `git rebase --exec`, is left for you to decide on.
- `saw govern` checks a checkout, switch, merge or pull however its options are written, such as
  `git checkout -m <branch>` or `git merge -m --abort <branch>`.
- `saw govern` holds an update that changes the folder git runs your hooks from until you let it in,
  even when nothing is found in it.
- In a terminal `saw govern` covers, every git command that can bring files into the folder is
  checked or asks you first, however it is spelled, including `git reset --hard` to a fetched commit.
- Staging files your folder has not had, such as `git reset` to a fetched commit, is checked before
  the index changes, and so is staging part of a file in your editor. A `gh` command that names its
  repository with `-R` is checked too, and after a clone or a new worktree you chose to run
  unchecked, the folder it created is scanned.
- `saw govern` judges a git command by what it would write into your folder and its index, whatever
  repository, index or objects the command or its environment names, against what saw let into the
  folder before, never against where your branch points. What saw holds stays out of
  the folder, and a clean update is written exactly as it was checked.
- An update that changes a file a hook manager runs or reads, such as a husky, lefthook or
  pre-commit hook, a file any of those names, a package.json script or Makefile a hook runs, or a
  file your git configuration has git run or include, is held until you let it in, even when nothing
  is found in it. A command that
  points git at files in a working tree to run, such as setting `core.hooksPath`, or that copies hooks
  from a folder in a working tree into a new repository, asks you first.
- A git command that writes a file it names, such as `git diff --output`, that fetches through a
  remote it adds or updates or through `git maintenance`, or that pushes into a repository with files
  on this machine, asks you first.
- In a terminal `saw govern` covers, a pull, merge or rebase that stops for conflicts is checked like
  any other update. When it is clean, saw brings in exactly what it checked and leaves the conflicts
  for you to resolve.
- In a terminal `saw govern` covers, git runs as typed in a repository with no working tree, such as
  a mirror clone, and saw never reports success for a command git did not run.
- saw removes each temporary file it makes as soon as it is done with it, not only when the run ends.
- On Windows, saw saves its own files, such as hook records, settings and what `saw govern` and
  `saw watch` keep, refusing any link on the way as it does on macOS and Linux, and `saw harden`
  places its controls, moves aside what is in their way and removes a known worm's staging kit
  there too.
- Each release publishes its container image to GHCR again, built from the same Linux wheel as the
  release on PyPI.
- A Ctrl-C that lands while saw is loading stops it with its one line, instead of sometimes printing a
  traceback and carrying on.
- `saw hook status` reports a repository whose saw hooks call a program that cannot run, and
  `saw hook repair` rewrites them.

## [0.17.6] - 2026-11-25

### Added
- Each release on GitHub carries a platform manifest naming the wheel for each system and
  architecture, a requirements lock that pins saw and every dependency by hash, and the SBOM under
  the release's name. The release's signed build provenance covers all three. See "Verify a release"
  in the docs to check a file and install with every dependency pinned.

### Changed
- Reports saw keeps for you now stay in one place and survive a restart: a full report too large for
  the terminal, a SARIF log that could not be written where asked, and reports whose folder cannot be
  written. saw gives the full path each time.

### Fixed
- When an update `saw govern` checked cannot be written into the folder, saw puts back what it had
  already changed before saying the folder was not changed, and tells you to check the folder when it
  cannot put it back. Putting a folder back with `saw govern restore` does the same.
- saw runs the real git even in a terminal where an editor's git stand-in comes first, so its own
  git work is not slowed down or given the stand-in's settings.
- `saw govern` no longer lets an update in over uncommitted work on a file the update changes. It
  leaves the folder as it was and says uncommitted work would be overwritten, as `git pull` does.
- The macOS wheel for Apple silicon is tagged for Apple silicon on macOS 11 or later, so an Intel Mac
  never installs it.
- A clean update `saw govern` checked lands in the folder even when the system's temporary folder is on
  another filesystem, as it is by default on Arch and Fedora. When an update cannot land, saw says why.

## [0.17.5] - 2026-11-24

### Added
- A wheel for Linux on ARM (aarch64), so `pip install stayawakebot` there installs saw complete.
- Every file of a release is listed in its `SHA256SUMS` and carries signed build provenance; check
  downloads with `sha256sum -c SHA256SUMS` or `gh attestation verify`.

### Fixed
- In a terminal `saw govern` covers, creating a branch with `git switch -c` or `git checkout -b`
  runs as typed.
- Pressing Ctrl-C while a scan is starting its workers ends it with saw's one line, never a Python
  error.

## [0.17.4] - 2026-11-22

### Fixed
- A signed pull, merge or rebase in a terminal `saw govern` covers is checked, and the commit
  that reaches the folder is signed as you asked.
- In a terminal covered by `saw govern install` or by the editor, a pull, fetch or checkout is
  checked, and applied when it is clean.

## [0.17.3] - 2026-11-18

### Added
- `saw scan --progress=jsonl` says what a target holds and how long it should take before it
  starts, then reports progress every few seconds. `--deadline SECONDS` stops a scan or a
  `saw govern prepare` check in time and still reports what it covered.
- When `saw govern` cannot check an update, it says why and leaves the decision to you: run the
  command as typed and scan the folder after, or leave it as it is. A terminal asks; elsewhere,
  `SAW_GOVERN_DECISION` decides.

### Fixed
- A held `saw govern` update is no longer a dead end. An update is no longer held for a
  finding the changed file already had. A held update says what to do, and you can let it in after
  review: a yes for a suspicious update, the folder name typed for an infected one.
- Ctrl-C ends saw with one line, `saw: stopped.`, and no Python error output, whatever the
  command is doing.
- Stopping `saw scan` from outside, as an editor or a CI timeout does, stops its workers too and
  lets go of its output at once, even when the scan is killed outright.
- `saw govern` checks a pull, fetch, merge, rebase, or a checkout of a branch from the remote,
  in a repository that tracks a remote, the way git runs it.
- Findings about a committed credential, or a .gitignore that may expose your environment file,
  read in their own words in reports, and say when they are worth a review.

## [0.17.2] - 2026-11-17

### Security
- saw's git hooks always start saw. After upgrading, run `saw hook repair`.

## [0.17.1] - 2026-11-16

### Added
- Every `saw mcp` answer names the saw release that gave it, so an agent can tell a verdict from
  an older saw apart from the current one's.

### Security
- The editor integration (`saw mcp` and the git stand-in) is built on an MCP library with no
  known security advisory.

## [0.17.0] - 2026-11-13

### Added
- A scan names a project it found and the lockfile to commit so saw can audit its
  dependencies -- a Dart, Rust, .NET or Gradle project with no lockfile was silent before.
- `saw watch status --json` prints the watcher's state as one JSON object -- the schedule, what is
  still open, and what happened since the last report -- for an editor or a script to read, naming
  no paths and no process numbers. `saw capabilities` lists it and the govern progress, verdict,
  and restore an editor reads.
- A dependency audit says when its advisory data is more than a month old, so a clean result is not
  mistaken for one checked against current advisories.

### Changed
- A known CVE in a dependency now surfaces at the advisory's own severity, so a critical
  remote-code-execution flaw in a framework reads as critical instead of a flat medium.
- stayAwakeBot is now licensed under Apache-2.0, replacing the previous AGPL-3.0-or-later or
  commercial dual license. You may use it freely, including in closed-source and commercial
  products, as long as you keep the copyright and license notices. Releases up to the previous
  version remain under their original terms.

### Fixed
- `saw fix amend` publishes the cleaned history over a protected branch when that branch allows
  force-pushes, rather than always setting it aside; when the branch blocks force-pushes, the
  message names the setting to change.
- `saw guard setup` bumps a gate's stale saw version even when its action pin is current, and
  `saw guard check` and `saw guard drift` report a scanner version that has fallen behind, not
  only the action pin.

### Security
- saw's own network connections now require TLS 1.2 or newer, refusing the retired TLS 1.0 and 1.1.
- A scan catches a payload that hides packed, obfuscated script inside a file posing as a font or other non-code asset.
- A scan flags a `.gitignore` changed to hide a worm's tooling and to stop ignoring your environment file, which leaks committed secrets.
- A scan catches a Python loader that pulls its payload from a blockchain transaction and runs it, as it already did for the JavaScript form.
- A scan flags an editor task that runs a payload posing as a font, now whatever extension it hides behind, not only the real font endings.
- A scan flags a real credential committed as a `${VAR:…}` default in a configuration file, with the value redacted, so a secret that silently falls back into use is caught.

## [0.16.0] - 2026-11-04

### Added
- **`saw govern restore` puts the open folder back on the tree saw let in.** It keeps your
  uncommitted work and moves the branch, so HEAD is not left detached, and it writes the same
  record a check does. An editor calls it instead of running git over a dirty tree; it works on
  every platform.
- **`saw govern` writes a durable record of a check an editor can read.** Per open folder it records
  checking, then held, applied, or finished without applying, with the verdict — keyed the way the
  editor keys a folder and kept in saw's state directory, so it survives the holding directory being
  removed. An editor reads the outcome there instead of parsing output or reading a successful exit
  as applied.
- **`saw govern verdict` says whether the open folder's tree is one saw let in.** It answers let-in
  (scanned clean by a hook, or applied by govern, clean or residue, with the tree still matching),
  not-let-in (an unknown commit, or a tree changed on top of one saw let in), or could-not-answer —
  reading what saw already recorded, scanning nothing and changing nothing. A residue apply counts
  as let in without widening the hooks' strictly-clean skip.
- **The wheel now ships saw's Rust binaries, so governed git works on a plain install.** A build hook
  compiles `saw-mcp` and `saw-git-standin` and bundles them in a platform wheel, so `saw mcp`, `saw
  govern install` and the git stand-in work after `pip install` wherever a built wheel is used.
  Where no Rust toolchain is present the wheel is pure Python as before, and governed git stays
  unavailable there rather than failing the install.
- **saw remembers a clean update it let in, so a change that came in outside the check stands out.**
  When `saw govern` lets a clean update into the open folder, it records that in the same ledger the
  scan-on-clone hooks use. A later check can then tell a working tree that reached a commit saw never
  checked — a change brought in by a tool that runs neither saw nor a git hook.
- **`saw govern install` checks incoming git and GitHub updates in your terminals too.** The editor
  extension already checks updates for folders you open in the editor; this covers an external
  terminal and the shells coding agents run, by putting saw in front of git and gh for your login
  shells. An incoming update is checked before it reaches the folder you are working in. `saw govern
  status` and `saw govern uninstall` show and take back the coverage; saw always falls back to your
  real git and gh.
- **saw's MCP server offers a govern tool a cooperating agent can call.** An agent that drives git
  itself can hand saw a bringing-files command and the repository; saw checks what would arrive in a
  holding area it owns and applies it only on a clean or residue verdict, leaving the folder unchanged
  otherwise. The agent waits for the verdict instead of running the raw command.
- **saw's MCP server tells an agent to let saw check an incoming update before it lands.** When an
  agent brings files in, the server's instructions say to run git the normal way, wait for the
  verdict, act only on a clean or residue result, not reach around the check, and tell the person —
  the same rules the agent guidance states, now stated at runtime to any MCP-capable agent.
- **An agent can bring saw online itself.** The vendor-neutral agent guidance now tells an AI agent
  that if saw is installed but not yet answering it, it can start saw's MCP server (`saw mcp`) and
  keep it open — so it can ask saw for a verdict while it helps, without a person wiring it up first.
  `saw mcp`'s reference says the same.
- **saw ships a git/gh stand-in the editor can place.** Before an incoming update reaches the open
  folder, a command that brings files in — pull, fetch, checkout, switch, merge, rebase, submodule
  update, and the GitHub commands that land files — is checked by `saw govern` and applied only when
  the check is clean. Other commands run as usual, and so does the named program when a check cannot
  be made. The stand-in is inert until a placer activates it.
- **`saw govern` reports its progress.** `saw govern prepare` and `apply` take `--progress jsonl`
  and emit a step as the update is checked (checking, scanning, verdict, applying), so a caller
  can show the user that saw is checking an incoming update and that it must wait for the result.
- **`saw govern` checks a git or GitHub update before it changes the open folder.** For the editor
  extension: `saw govern prepare` carries a pull, fetch, checkout, switch, merge, rebase, submodule
  update, pull-request checkout, repo sync, or release/artifact download out into a holding directory
  and scans what arrived, leaving the open folder untouched; `saw govern apply` makes the folder match
  a checked tree only when the scan was clean or residue, keeping uncommitted work. Nothing from the
  incoming repository runs, and nothing is pushed.
- **`saw audit` reads the Windows start-up surface.** What the machine starts at sign-in, at boot, on
  a schedule, as a service and on a system event is graded like a launch agent or a systemd unit,
  and one that cannot be read is unknown. Not every Windows start-up place is read yet, so the
  audit says so and does not call rotating credentials safe on that ground.
- **`saw guard setup` gates more than one long-lived branch.** `-b dev -b main` installs one
  workflow that scans pushes to both, identical on each branch, so promoting `dev` to `main` does not
  conflict on it.

### Security
- **`saw scan` flags a project script that runs a bootstrap before it starts.** A `package.json`
  script that prepends a bare `node <file> &&` before its real `dev`/`build`/`start` command is
  reported for review, so a payload wired to run when the project is started is surfaced even when
  the file it runs is packed in a way no other check recognises.
- **`saw scan` flags a loader that hides its next stage in a blockchain transaction.** Code that
  reads a transaction from a public explorer or node and runs what it carries is reported — in
  JavaScript and in Python — so a payload fetched from the chain instead of a web address is still
  caught. A read that only displays a transaction is left alone.
- **`saw harden` turns off an auto-approved command that names arguments when the command it
  starts with is one saw treats as risky** (`yarn dev`, `yarn lint`). `bun`, `bunx`, `deno`,
  `make`, `mvn`, `gradle`, `go`, `cargo`, `pip`, `uv`, `docker`, `kubectl`, and `supabase` are
  treated as risky. An approval you set for a command that is not risky is left as it is.
- **`saw harden` hardens every editor and its profiles fully.** Every command an agent may run
  without asking is turned off, the editor asks whether to trust a folder every time it opens one,
  and a window with no folder open is not trusted. `saw watch` runs `saw harden` on every pass, so
  these stay in place. `saw harden --take-back --ide` gives back only the editor settings, and
  `saw watch` leaves them until `saw harden` runs again. `saw audit` reports these settings and
  changes nothing.
- **An editor that does not say automatic tasks are off is reported as a warning.**

### Fixed
- **When saw needs you signed in to GitHub, it says how:** `saw auth app register` or
  `gh auth login`. When GitHub refuses what saw tried, saw says what to sign in with, in plain
  words.
- **`saw guard setup --remote` no longer opens a keychain prompt.** saw's own GitHub clones do not ask
  your credential helpers, so they neither prompt nor store saw's token in your keychain.
- **`saw guard setup` and `saw guard check` find the latest SAW Guard release** when the credential
  saw holds cannot read it.
- **`saw guard setup --pr` from a clone that pushes over SSH no longer asks for the `workflow`
  scope.**
- **A linked `node_modules`, or a package directory that is a link to another install, is compared
  with the lockfile of the install it points at.** A scan no longer reports each package there as
  swapped against this folder's lockfile. When a package does not match, the finding names the
  folder that lockfile is in. A version named in `package.json` is still reported when that
  lockfile lists another.
- **MAL-2026-5187, which its publisher withdrew, is no longer reported from an advisory database
  saved by an older saw.** Every other known-malicious package in that database still is. A scan
  and `saw db status` say when the database was saved by an older saw, which can still report an
  advisory its publisher withdrew; `saw db update` rebuilds it.

### Security
- A scan of a repository that has no working tree reads the files that repository holds. One that
  cannot be read is not reported clean. A scan of a folder, and a bare `saw scan`, include the bare
  and mirror clones in it.

## [0.15.0] - 2026-10-22

### Added
- **A program can answer the questions a terminal asks during `saw fix`.** `--ask=jsonl` on
  `saw fix` and `saw fix amend` writes each question as one JSON object on stderr and reads one
  answer from stdin. Without it, a terminal is asked as before and a pipe is not. Several
  repositories, or `--remote`, are not asked either way. `saw capabilities` lists `fix.ask.json`.
  The `saw fix --json` record includes the choices that were made.

### Changed
- **`saw govern verdict` names the commits and carries a machine code.** The JSON adds `head`
  (the commit checked out now), `let_in` (the commit saw let in, or absent), and `code`
  (`let-in`, `unknown-commit`, `tree-changed`, `could-not-answer`), so an editor keys off the
  code and the commits rather than matching the prose `reason`.
- **saw's MCP server tells an agent one thing.** The server instructions and the
  `saw_govern_update` tool now agree: run git the normal way and wait for saw's check, and
  where saw is not already in front of your git call the tool to get the same check — not the
  earlier run-normally versus do-not-run-raw contradiction.
- **The govern check record shows its steps.** As a check runs, saw writes each phase —
  scanning, then applying — into the durable per-folder record, not just checking then ready,
  so an editor can show the steps of a check a terminal or an agent started, not only one it
  ran itself.
- **Releases build and publish the platform wheels, not only the sdist.** The release pipeline
  builds a wheel per desktop platform (macOS x86_64 and arm64, Windows, and Linux via
  manylinux) that bundles saw's Rust binaries, alongside the sdist, so a plain `pip install`
  gets governed git where a built wheel matches and still falls back to the sdist elsewhere.
- **The README no longer has a sponsor section.** The commercial-license contact is a mailto link
  labeled Contact.

### Fixed
- **A package installed in saw's folder is included with the others.** When you agree, `saw fix` also
  takes a known-malicious package out of a `package.json` there. A copy an older `saw fix` kept is
  not treated as one of those packages, and it is still removed once its fix is committed.

## [0.14.0] - 2026-10-22

### Added
- **An editor can ask saw without starting it for every question.** `saw serve --stdio` stays
  running and answers a scan, a scan of named files, a verdict, and an audit, with the same JSON
  as `saw scan --json` and `saw audit --json`. A later question about a folder that has not changed
  reuses that result. `saw mcp` is what an editor's agent connects to. Neither command changes
  files. A question that does not finish, or a session that cannot start, is not verified.
  `saw capabilities` lists `serve` and `mcp`.
- **Live progress can be turned on when saw's output is not a terminal.** `--stream` and
  `STAYAWAKE_STREAM=1` show each step as it runs. `--no-stream` and `STAYAWAKE_NO_STREAM` still turn
  it off, and they win. With `--json`, the document stays on stdout and the steps stay out of it.
  `saw capabilities` lists `stream`.
- **`saw capabilities` says what the installed saw supports.** `saw capabilities --json` lists its
  version, the schema version of each JSON document it prints, and its features, so an editor
  extension or script can check for a feature instead of comparing version numbers.
- **Every JSON document saw prints starts with a `schema_version`.** That covers `saw scan`, `saw fix`,
  `saw audit`, `saw hook status`, `saw hook install`, `saw hook repair`, `saw doctor`, `saw auth status`
  and `saw guard drift` with `--json`, and the `-d` report. The version changes only when a change
  would break a reader; a new field does not change it.
- **`saw audit --json` prints the rotation verdict for a program to read.** It says whether changing
  credentials is safe, safe once you confirm the items it names, unsafe, or the audit did not finish,
  and it lists each finding.
- **`saw hook status --json` says whether scan-on-clone is in place.** It names the git events the
  hooks cover and each problem, with the command that addresses it. `saw hook install --json` and
  `saw hook repair --json` print that same document as it stands after they run, and what they changed.
- **`saw fix --json` names the branches it made and what it could not do.** Each repository's record
  names the clean-up branch and the branch it was made from, what was removed, and, when uncommitted
  work was saved or could not be saved, that branch or the reason. It says when the fix is only part
  of what was found, when history still holds what was removed, and what the report leaves for you
  to decide.
- **`saw scan`, `saw audit` and `saw fix` can report progress for a program.** `--progress=jsonl`
  writes one JSON event per line on stderr: when the run starts, each step or target, and when it
  finishes. The report on stdout is unchanged, and the human progress stays off stderr.
  `saw capabilities` lists `progress.jsonl`.
- **An editor task, an editor setting, and a package script name the line they sit on.** The report
  and `saw scan --json` show that line.

### Security
- **`saw scan` reads more of a repository's files.** `saw fix` removes a confirmed payload found in
  them as it does anywhere else. Re-run `saw scan` on repositories you scanned before this release.
- **Copies an older `saw fix` kept in your checkout read residue.** `saw fix` removes each one once
  its fix is committed.

### Fixed
- **The container image carries certifi 2026.10.19.** The image's pinned dependencies move to the certifi
  release that fixes the critical advisory in the CA bundle it ships.
- **A copy kept by an older `saw fix` is recognised when it is its own file.** On a repository that keeps letter case, a tracked path spelled differently no longer stands in for a different file, and `saw fix` removes the copy once its fix is committed. The same file is left where it is.
- **`saw fix` names every branch that still carries what it removed.** A branch fetched from origin
  is named as well as a local one, such as `origin/feature`, with `saw fix amend` to take it out,
  so a fresh clone or a CI checkout no longer leaves the other branches unnamed.
- **The README's SAW Guard example pins the current release.** It pins SAW Guard v0.2.0 by its
  commit SHA, and the text beside it names scanner 0.14.0, the version the example installs.
- **A payload the repository's history still stores has its own heading.** `saw scan --history`
  shows it under **Stored in history**, apart from the notes on what the scan covered, and names it
  as `stored_payload` in `--json`; the verdict is unchanged. When a path keeps more versions than
  the history read takes, the line says how many it left and that their state is unknown.
- **`saw scan --history` reads all that the repository keeps.** It reads every stash entry and what
  each checkout of the repository holds, as `saw fix amend` does when it checks what still holds a
  payload, and when it cannot list one of them the history reads as read in part, not as clean.
- **An installed package is read against its own lockfile, at its version.** An installed npm package
  that the lockfile beside it, or above it, does not list is reported off-lockfile even when another
  project's lockfile in the checkout names it, and so is one installed at a version its lockfile does
  not list; the finding names the version the lockfile lists. An aliased dependency is read as the
  package it installs, so a known-malicious package behind an alias is reported by the lockfile audit.
- **`saw fix amend` reads every version another checkout of the repository keeps.** When it looks
  for the earlier versions of a file a merge swept, it reads every stash entry and what each checkout
  holds, as `saw scan --history` does, and when it cannot list one of them it says so for review.
- **`saw` runs on Windows.** `saw scan` reports a folder there, and `saw watch` and `saw harden`
  do there what they do on macOS and Linux.

## [0.13.1] - 2026-10-20

### Fixed
- **The container image carries aiohttp 3.14.4.** The image's pinned dependencies move to the aiohttp
  release that fixes two denial-of-service advisories, with the yarl release it requires.
- **The checkout and pull hooks name what they found when they warn of suspicious signals.** The
  warning lists each finding and where it is, as the infected warning does, confirmed ones first and
  at most five; both warnings then say how many more there are and that `saw scan` lists them all.
- **saw's checkout and pull hooks agree with `saw scan`.** After a checkout, pull or rebase that
  leaves the lockfile alone, the hook no longer reports every installed package as off-lockfile, and
  what it says about the project as a whole is what `saw scan` says, whichever files the operation
  changed.

## [0.13.0] - 2026-10-19

### Added
- **`saw fix --json` and `saw guard drift --json` say what each repository came to.** `saw fix --pr
  --json` prints, for each repository, whether its fix became a pull request, a fork pull request, a
  patch, an issue or a prepared branch, was skipped or failed, and why. `saw guard drift --json`
  prints each repository's state and what became of its tracking issue. Progress stays on stderr.

### Changed
- **The CI gate is called SAW Guard everywhere.** `saw guard setup` installs it as
  `.github/workflows/saw-guard.yml` with a `saw-guard` job, and its findings and drift issues say SAW
  Guard. A gate already installed under its earlier name keeps working and is still checked and
  updated, and a drift issue opened under that name is still updated and closed.

### Fixed
- **A pull request GitHub Actions may not open names the setting to turn on.** When a repository
  does not let GitHub Actions open pull requests, `saw fix --pr` and `saw guard setup --pr` say to
  turn on "Allow GitHub Actions to create and approve pull requests", where they used to guess at
  the network or the token's scope.
- **`saw guard drift` no longer reports an issue GitHub refused.** When GitHub refuses to open,
  update or close the drift issue, the run says so and fails, where it used to report the issue
  opened, updated or closed and pass.
- **The setup examples show the current release, as code only.** The Action workflow in the README
  pins the current scanner release, and the setup examples carry no comments; what each line does
  is in the text beside them.

## [0.12.3] - 2026-10-19

### Fixed
- **A withdrawn advisory no longer marks a package as malware.** An advisory its publisher withdrew,
  such as the one that flagged every version of the Supabase CLI, is left out of the advisory
  database. Run `saw db update` once to rebuild yours.
- **`saw fix amend` no longer leaves a payload in commits older than the infection it cleans.** A
  version left under an old name, one removed by hand before a new infection in another file, or one
  on a branch with nothing else infected is taken out too, instead of staying behind while the run
  reports success. A branch only such a version reaches that cannot be moved is left as it is and
  named, and the rest is still cleaned.
- **`saw fix amend` no longer stops at a file that was renamed after the payload arrived.** A copy
  your allowlist covers is left as it is, and when something is still reachable, the run names the
  file and a commit of yours that holds it.
- **`saw fix amend` cleans every branch that carries a payload it has proven.** A branch that brings in
  the same files a forged commit delivered on another branch is no longer left behind, and the other
  files that came in with them are put to you. It also no longer writes a file from another branch
  into a branch it cleans.
- **A target named after an option is accepted.** `saw fix amend -c config/security.yml .` amends the
  repository you are in, as `saw fix amend . -c config/security.yml` does; any command takes its
  targets on either side of its options.
- **A push GitHub refuses over your private address says which address.** When amend already commits
  under your noreply address, the refusal names the commit it republishes with its original author
  address, instead of asking you to change `user.email`.

## [0.12.2] - 2026-10-18

### Fixed
- **`saw fix amend` no longer stops because it cannot sign.** When the commits it replaces are signed
  and this machine has no signing set up, it signs with a key you already have that GitHub lists as
  your signing key, or makes the new commits unsigned and says so. It no longer asks you to set up
  signing.
- **`saw fix amend` rewrites only the repository you are in, or the ones you name.** A bare run had
  started rewriting every repository under your home folder, and `--remote` with no repository
  named rewrote your configured or own GitHub repositories. With nothing named it amends only the
  repository you are in; a folder that holds repositories, configured targets and `--remote`
  without a repository are refused, and nothing is changed.
- **The worm gate is SAW Guard, `Ndevu12/SAW_GUARD`, everywhere.** `saw guard` and `saw audit` find a
  workflow that uses it, a gate `saw guard setup` writes pins it, and every message and page calls it
  SAW Guard.
- **The documentation and help examples use placeholder names** — `your-org`, `your-user` and
  `your-org/your-repo` — instead of real organisations, accounts and repositories.

## [0.12.1] - 2026-10-17

### Fixed
- **A bare `saw scan` scans your home folder**, as `saw scan ~` does, wherever you run it, and a
  bare `saw fix` fixes what it finds there. Outside a repository it stopped with an error.
  `saw scan .` and `saw fix .` act on only the folder you are in.
- **A package that carries a link to a git folder it did not ship is scanned in full.** saw reads
  it as a plain folder instead of reporting it as unreadable, so it no longer leaves a sweep of
  your home folder incomplete.
- **The note after a scan names every folder holding code that runs when it is opened, installed
  or built**, with how many there are. It says that code may have run if you opened, installed or
  built one of them, and still says to run `saw audit` before you change any password or token.

## [0.12.0] - 2026-10-16

### Added

- **The commands that remove a compromised dependency end with a link to read before you run
  them**, on the terminal, in the written report and in a fix pull request. The page says what
  each command changes, what it may break, and what to do first when a known-malicious package
  was installed.
- **`saw hook install` also puts saw's hooks in the folder git runs every repository's hooks from**,
  when that folder is yours alone, keeping your own hooks there running.
- **`saw hook install` also scans the repositories you already have, with git 2.54 or later.**
  With an older git, it says to update git.
- **`saw audit` names a hook set in your global git settings**, with the events it runs on, as it
  names a global `core.hooksPath`; one you switched off is not named.
- **`saw watch` tells you on your desktop.** A notification appears when it stops code, when code it
  stopped before comes back, when code could not be stopped, and when it has not been able to
  check the machine for a while. Code that came back, and code that could not be stopped, are
  repeated every hour until dealt with. A short report arrives once a day, on quiet days too.
  While code that came back or could not be stopped is not dealt with, or the watcher has stopped
  checking, every other `saw` command prints one line saying so, whether or not a notification
  was shown; `saw watch status` lists the same with what happened since the last report, and
  `saw audit` reports code that came back or could not be stopped. When code comes back, saw
  and `saw harden` say to run `saw harden`, then `saw audit` to find what brings it back. On
  macOS the notifications come from Script Editor; `saw watch` sends one when you set it up so
  you can allow them. If this machine already checks itself, run `saw watch stop`, then
  `saw watch`, once after upgrading.
- **`saw audit`'s advice for a compromised machine names what to run.** The response order it
  prints on active host persistence, and the fixes on the findings that lead to it, say to run
  `saw harden` where they used to say to take the machine off the network.
- **On a terminal, `saw fix` and `saw fix amend` ask about the other files added in the same
  commit as the malware.** Each file shows how many of your project's files mention it. You take out
  all of them, some, or none; Enter keeps them. `saw fix` removes the ones you take out in the
  branch it prepares; `saw fix amend` removes them from your history. Your answers are kept, so a
  file is not asked about twice. Without a terminal, none of them is removed: they are named, and
  the run is not called done or clean until you decide.
- **When `saw fix amend` asks about the files of a merge that brought the malware one by one, a
  file you remove is taken out of that merge and the commits after it.**
- **`saw hook` now checks a push before the code leaves your machine.** On `git push`, it checks
  every file version the push would publish, on every branch and tag you push and in earlier
  commits of the push, as committed rather than as your working folder holds it, and what each
  branch or tag will serve once the push lands, including one pushed back to an older state. It
  names a worm it finds and the commit that carries it; the push always goes through. A push it could not check in
  full reads as not verified, never clean, and saw checks the rest the next time the repository
  pushes. In a repository that uses Git LFS, large files upload as before. Run `saw hook repair` to
  add it to repositories saw already set up.

- **`keep_dirs` — directories a fix never removes.** Empty by default. Write each one relative to
  the repository root: `data` keeps that directory at the root, `dist/assets` keeps one directory
  of a generated tree, and anything inside a kept directory stays too. `exclude_dirs` says what is
  not scanned and no longer decides what is removed, so a generated tree is still cleared. The run
  names what it left because you asked.

- **`saw fix` now removes the confirmed payload from the checkout you are standing in**, not only
  from the branch it prepares. It reads your checkout as it stands, so a file you have not
  committed, one you committed but have not pushed, and one only your own branch carries are all
  removed, and nothing is copied aside. It also reads the directories a scan leaves out, wherever
  they sit, and your staged changes, including a staged file no longer on disk. A link it confirms is removed; the file it points at goes only when that file carries the
  payload itself. A file it could not read leaves your checkout un-clean, and is named when you
  are there to read it; one that is already gone does not. Until your checkout is read in full,
  the installed tree is left and each confirmed file is removed on its own.

- **`saw fix` saves your uncommitted work on a local branch of its own**, once the cleanup is done
  and as your working tree then stands. It is named `saw/uncommitted-…`, is never pushed, and leaves
  your branch as it was. Files your `.gitignore` covers, and files saw could not read, stay on disk
  only.
- **`saw fix` takes what it confirmed out of your staged changes**, back to what your commit holds;
  a file in the middle of a merge keeps its other versions and stays unresolved.
- **`saw fix` reports your history on its own.** When your commit, another local branch or a stash
  entry still stores what it removed, or a payload your commit holds that your staged changes or
  the file on disk no longer show, the run names where and the remedy — the fix pull request, or
  `saw fix amend` for your own commits — and says your checkout is cleaned.
- **On a terminal, `saw fix` asks before removing a known-malicious dependency from `package.json`.**
  It names the package and the files that declare it; `yes` removes it from your checkout and from
  the branch saw prepares, and Enter keeps it, since your code may rely on it. Without a terminal
  nothing is removed: the package is named with the command to remove it, and your checkout is not
  called clean while it is still declared. A package with an advisory is never removed, and in other
  ecosystems saw names the package and the command to remove it.
- **saw now lists the compromised dependency versions** — once at the end of a scan, at the top of a
  saved report, and in the remediation pull request, with the command to remove each one.

### Security

- **A repository's git settings are graded by where they really point.** Re-run `saw scan` on
  repositories you scanned before this release.
- **saw's own git commands run no git hooks, including hooks defined in git settings.**
- **saw writes the files it keeps for itself only where they were named, including under `sudo`.**
  When it cannot, it writes nothing there and says so.
- **On macOS, saw lists running processes with the system's own `ps`**, whatever is first on your
  `PATH`.
- **`saw scan` reports a merge commit it could not read as not read, never as clean**, and reads
  file content that a ref names directly.
- **saw's git commands read each repository as it stores it, and never fetch from it on their own.**
  Only fetching and pushing reach the network, over HTTPS or SSH.
- **A scan now reads every well-formed editor settings, task and manifest file it meets.** Some
  valid files were read as empty, so what they declared went unexamined. Upgrading is recommended;
  rescan repositories you scanned before.
- **A scan now examines the programs a repository's own git settings and hooks would run.** It
  covers every worktree and every submodule of the repository and every settings file your git reads
  for them; when it cannot be sure what your git reads, the repository is reported as not read in
  full rather than clean. One that is confirmed malicious is reported as an infection. When it
  carries a known payload, `saw fix` removes it: a hook set in your git settings as its whole
  definition, any other setting as that one value. Anything else it reports, and anything set in a
  file outside your checkout, is named for you to review. While a confirmed hook is still in place,
  `saw fix` leaves your uncommitted work and staged changes as they are and says so; remove the hook,
  then run `saw fix` again. A program git would run on its own is reported for you to review; accept
  one you set up yourself with an allowlist entry that names its `evidence`.
- **Scanning or fixing a repository no longer runs programs that repository's own git settings name.**
  The signing program and credentials a fix uses come from your own git settings, never the scanned
  repository's. `saw fix amend` leaves a checked-out branch where it is, with the reason, when a
  file it would rewrite on disk passes through a filter such as Git LFS.
- **A scan no longer calls a repository clean when a git command it runs does not answer in
  time.** The repository is reported as not read in full.
- **The branch `saw fix` saves your uncommitted work on carries nothing saw confirmed**, and no
  copy of it is written into your repository on the way there. A file the run cleaned in place is
  saved as it now stands; any other file saw confirmed is kept out, and the run tells you how many.
- **A payload another name on your machine also points at loses its content, not only its name**,
  so a shared copy does not stay live after the run.
- **`saw fix` no longer calls your checkout clean when it confirmed something it did not clear.**
  Anything it confirmed and left behind is counted, named when you are there to read it, and sends
  the run for review.
- **A package name from a scanned lockfile can no longer shape a command saw hands you.**
- **saw names the compromised versions instead of a version to install.**

### Fixed

- **`saw harden` places its controls where something is already there.** It moves what is there aside,
  and `saw harden --take-back` puts it back; a known worm's staging kit there is deleted instead, keeping only
  the facts about it. Where only an administrator can do this, it says to run it again with sudo.
- **`saw audit` recognises a known worm's staging kit.** It reports it as a sign that worm ran on this
  host, holds credential rotation and says to run `saw harden`, also when `saw harden` could not finish
  removing it. Anything else in those folders reads as before.
- **A branch a ruleset protects is no longer reported as unprotected.** `saw audit --repo` and `saw guard
  check` read the rulesets that apply to the branch as well as its branch protection, say which protects it, and
  still report a worm gate that neither requires.
- **`saw audit` shows every result it has no answer for.** Each is listed with what stopped it, where the
  report used to say no issues were found; `-f` fails when `--repo` could not check whether the branch requires the
  worm gate.
- **`saw audit --verify` says what it found where a staging artifact sits in several places.** When the
  scan reads every place in full and finds no worm markers, the finding says so, and the report no
  longer asks you to run `saw audit --verify` again; it still says not to rotate any credential yet.
- **`saw harden` leaves no empty folder it could not lock.** On Linux without sudo it removes a folder it
  created when it cannot lock it and says to run it again with sudo, so `saw audit` no longer reads saw's own
  leftover as staging; a folder that was there before, or holds anything, is never removed.
- **saw's `sudo` advice runs the saw you ran.** When saw is installed in a virtual environment or with
  pipx, `saw harden` names it by its full path in the `sudo` command it gives you, which sudo would
  otherwise not find.
- **One git command shows the worm warning once.** When saw checks twice within one git command, as a
  pull that rebases does, each finding is shown once; a finding not yet shown is still shown, and every
  check still reports the repository infected.
- **A fix saw publishes keeps your email address private, and a refused push says why.** `saw fix amend`
  commits its rewrite under your GitHub account's noreply address when the address you commit with
  differs, so your own address is not published; a push GitHub still refuses says why in GitHub's words.
- **Your saved work is committed as you.** The local branch `saw fix` saves your uncommitted work on is
  committed under the name and email you set for all your repositories, where it could fail before; with
  none set, saw says how to set them instead of guessing one.
- **`saw audit --help` says the audit is read-only**, as its documentation does.
- **A package that only builds a control character is no longer reported as a loader.** A terminal password
  prompt such as getpass, installed or in a project's own files, no longer makes the project infected or
  rotating credentials unsafe; every loader that runs what it builds is still confirmed.
- **`saw discard --branch` says when the fix branch was never pushed,** or when it cannot check origin
  for a copy, instead of reporting that deleting the remote branch failed.
- **A git command runs saw's check once.** A clone, checkout, pull, rebase or push now runs saw's check
  once instead of twice, with the same verdict.
- **`saw fix amend` says how to make a signature it needs** when the repository signs its commits and
  none can be made, and to run it again once one can.
- **Erlang's own disk helper is no longer reported as code that is not on disk.** On a machine running
  an Erlang program, `saw audit` no longer calls rotating credentials unsafe because of it, and `saw harden`
  and `saw watch` leave it alone; every other shell handed its program on standard input is still reported.
- **An editor task that hides itself is found however its file says so.** A task that runs when the
  folder opens and hides itself now reads as one that hides, read the way the editor reads it. A task
  the editor shows is still for you to check.
- **An editor task that hides itself to run an ordinary build is for you to check.** A task that keeps
  itself out of sight and runs only an ordinary build, install or watch command when the folder opens
  is now reported for you to check instead of read as infected. One that runs anything else still reads
  infected, and a payload in a package script it runs, including one an install runs, still does.
- **A git hook or git setting that runs a disguised payload is found.** A hook, an alias or another
  setting git runs that runs a font file as code now reads infected, and `saw fix` takes such a setting
  out as it does one carrying a known loader. A hook that only converts a font is not reported.
- **A package script an editor task runs when the folder opens is checked.** When a task runs an npm,
  pnpm, yarn or bun script as the folder opens, the script is read from the project and checked as the
  task's own command is; a payload in it reads infected whether the task shows itself or not.
- **A Claude Code hook that runs downloaded code is found however it runs it.** One that downloads or
  decodes code and runs it through `cmd`, PowerShell or a pipeline now reads infected, as such a git
  hook already does. A hook that only downloads a file is still not reported.
- **A git hook whose text only shares words with a decoy file is not a payload.** A hook that prints the
  name of a project, for example, is no longer reported as infected. A hook that carries a known payload
  still is.
- **An image saved under another image format's name is for you to check, not a payload.** An SVG
  picture saved as a `.png`, for example, is reported as something to check by hand, not as infected.
  A file under an image's name that holds code is still reported as infected.
- **What deno or bun runs is what saw checks.** A running program or an entry that starts at login and
  runs a script with `deno run`, `deno serve` or `bun run`, code with `deno eval` or `bun --print`, or a
  program read from standard input is checked for that script, code or program.
- **The first-scan guide says that a scan sends nothing anywhere and needs no token.**
- **A Claude Code hook or an editor task that builds a font is not running a disguised payload.** One
  that only writes a font file, such as building an icon font, and a Claude Code hook that converts a
  font with a font tool, are no longer reported as infected. One that runs a font file still is.
- **A payload saved as an Embedded OpenType font is found.** A `.eot` file that holds code instead of a
  font now reads as a disguised payload, as the other font formats do; a real `.eot` font reads clean.
- **An editor task that runs a disguised payload is found however the task file sets the command it
  runs**, including the settings for one platform and the command a task file sets for all its tasks.
- **An editor task that hands a font file to a font tool is not a disguised payload.** A task that
  converts or subsets a font with a font tool is no longer reported as infected. Every other task that
  names a font file still is, and a task that runs a payload disguised as an Embedded OpenType font is
  now found too.
- **saw reads a known loader's marker as an infection however it is quoted or spaced.** Written with
  double quotes, or with spaces inside its brackets, it was read only as something to check.

- **An editor task that stays in sight is not infected.** A task that runs when the folder opens and
  keeps itself in sight, such as a background watch task in its own terminal, is reported for you to
  check. A task that hides itself is still reported as infected. A task file with a setting of an
  unexpected kind no longer stops the scan.
- **An editor setting that lets tasks run when the folder opens is for you to check.** In an ordinary
  project it is reported as something to check by hand, not as infected, including beside a task that
  stays in sight. The known implant's settings still read infected and `saw fix` still takes them out.
- **A routine cleanup of your home folder is not a home wipe.** A command that tidies up stray files,
  such as `.DS_Store`, is no longer reported as code that destroys your files. Code that wipes your
  home folder is still reported as infected.
- **A project's own install script that downloads and runs a setup script is for you to check.** It
  is reported as something to check by hand, not as infected, and `saw fix` leaves your installed
  packages and lockfile in place for it. The known worm's install script, and an installed package
  whose install script runs a download, still read infected.
- **saw's hooks never hang when started without input.** The push hook and the hook that
  runs after an amend or a rebase no longer hang when started without any input; they still check what
  they are given and run your own hook. Hooks an earlier saw installed are brought up to date without a
  warning.
- **A merge commit that slips in a known payload reads infected**, at critical, and the scan names
  `saw fix amend` to take it out of the repository's history, also once the files themselves are
  clean. A merge commit that only adds code of its own is shown at medium, in yellow, as something to
  check by hand. For such a merge alone, `saw fix` changes nothing in your checkout. A file a merge
  brought in that cannot be read in full is named, and that merge is never reported clean. An allowlist
  entry that names `evil-merge` does not cover a merge that carries a known payload.
- **An issue or pull request that lists findings says how many more there are.** The issue saw opens
  for an infected repository, the issue it opens when it cannot open a fix, and the fix pull request's
  list to review show the confirmed findings first and end with how many more there are; no finding
  drops out of a list without a word.
- **saw's hooks check what landed.** A pull, a rebase or a branch switch no longer spends seconds
  re-checking every merge in the repository each time. An amended or rebased commit is scanned for
  what it changed. Hooks an earlier saw installed are brought up to date without a warning, and the
  push hook says to install Git LFS when a repository needs it.
- **The text a scan quotes from a file for a finding starts at a whole word**, where it could start
  partway through one, as in a `.gitignore` finding that showed `ode_modules`. An allowlist entry that
  names such a finding's `evidence` needs the new text; until it is updated, the finding is reported
  again.
- **`saw hook` says what it did.** `saw hook install`, `repair` and `uninstall` say what they did in a
  line for each kind of change, with the command to run for what is left. `saw hook install` says when
  a folder you named does not exist or holds no repository. `saw hook uninstall` also takes saw's hooks
  out of the repositories you gave them to or they have run in, and puts back the hooks of yours they
  ran before. When a check by saw's hooks could not finish, the warning says the repository or push is
  not known to be clean.
- **A scan that finds, in a folder on this machine, an install script that drops a known payload or
  runs an AI assistant without asking, or a known-malicious package says it may already have run and
  to run `saw audit` now**, as it already did for a code loader.
- **Shell projects such as oh-my-zsh no longer scan infected.** A project that removes a folder of
  its own was reported as deleting your home folder.
- **`saw scan`, `saw fix` and `saw guard` say what they did.** `saw scan --history` no longer says
  that only the working tree was scanned. `saw fix`, `saw fix amend` and `saw guard` name the folder
  they looked in when it holds no repository, before asking for any credential, and add no note about
  this machine when they examined nothing. The note about this machine after a scan or a fix says
  plainly what not to do and to run `saw audit` before changing a password or token.
- **`saw harden --take-back` says what it did.** A location that is not on this machine no longer
  reads as redirected or leaves the run unfinished; when it finds none of its controls it says so;
  and it says what is left, each kind with what to do about it.
- **A clone saw finds infected shows its warning once.** With git 2.54 or later the warning was
  printed twice for the same clone.
- **`saw scan` names each path it could not scan and why** — a path that does not exist, a pattern
  that matched nothing, or a folder this account cannot open — and says nothing was scanned.
- **`saw harden` no longer stops ordinary programs, and `saw audit` no longer reports them.** On
  Linux it could take programs you rely on, your desktop among them, for code with no file behind it
  and stop them, freezing the machine. When stopping code needs root, your system asks for
  permission with its own prompt, and only from an account that administers the machine; saw never
  asks for a password.
- **Scan-on-clone scans a repository's submodules when they are first checked out**, and a
  repository that a branch checkout (`git checkout <branch>` or `git switch`) first fills after
  `git clone --no-checkout`. Run `saw scan` on repositories with submodules you cloned before this
  release.
- **`saw audit` keeps checking start-up entries when the record it keeps of them is damaged**, and
  replaces the record on that run.
- **Scan-on-clone scans what a file checkout writes** (`git checkout <rev> -- <paths>`,
  `git checkout -- <paths>`, `git restore`), and reports a clone scanned clean only when all of its
  files are on disk. Run `saw scan` on repositories where you checked out files before this release.
- **After `saw db update`, saw's hooks and the pre-push check read again what they had already
  checked**, so a package the updated database lists as malicious is reported on the next push or
  checkout.
- **`saw guard check` grades the gate that actually guards the branch** when a repository runs the
  scanner in more than one place. Re-run `saw guard check` on repositories you gate this way.
- **`saw hook install` and `saw harden` read git's hook and template settings as git does.** A
  template folder set in a file your git settings include is used, not replaced; a repository set to
  run its hooks from no folder gets nothing written into its working tree; and when saw's hooks will
  not run, because git runs hooks from another folder or this shell gives new clones another
  template, both say so instead of saying clones will be scanned.
- **Documentation links are short and open the hosted documentation.** `saw audit` and the issues
  saw opens link to short addresses such as `saw-docs.ndevuspace.com/go/clean-audit/`, which keep
  working when a page moves. The README and support guide link to saw-docs.ndevuspace.com instead
  of the files in the repository, so the README's links also work on its package page.
- **A target that could not be scanned reads as not clean in the saved report, and appears as an
  alert in code scanning from the SARIF upload. A scan or `saw fix` run that reports on
  repositories ends by telling you to run `saw audit` before you rotate a credential.** The advice
  for a known-malicious package says the same.
- **`saw hook install` says the hooks are not installed when git's configuration runs hooks from
  another folder, and that it could not verify them when that setting cannot be read. A hook that
  could not finish its scan says the code is not verified and what to run.**
- **`saw scan --history`, `saw fix amend` and the push check read both a stored file's own text and
  the content Git LFS keeps for it.**
- **`saw scan --history` reports a history read that stopped early as read in part.**
- **`saw fix amend` takes malware out of every commit it rewrites.** A confirmed copy still in the
  rewritten history stops the push. A file left for you to recover, a copy on a branch or tag amend
  does not rewrite, and a file it could not read in full are named.
- **The pre-push check names every file it could not finish reading.**
- **The pre-push check, `saw scan --history` and `saw fix amend` read a stored file the way the scan
  of your checkout reads the same file.**
- **`saw scan`, `saw audit --verify`, the pre-push check and `saw fix amend` read every text file in
  full, whatever its size or name.**
- **`saw scan`, the pre-push check, `saw scan --history` and `saw fix amend` read large binary files
  in full too**, such as images and fonts. Re-scan repositories you rely on.
- **The pre-push check, `saw scan --history` and `saw fix amend` read a file kept in Git LFS when the
  repository holds its content, and name it when it does not.**
- **`saw fix amend` reads the repository's past commits when the checkout is clean.** Malware
  removed by hand, or kept only on another branch, is taken out of the commits that hold it, and a
  tag or other ref that still holds malware is named.
- **`saw fix amend` removes the malware an evil merge brought when a harmless file beside it, such
  as an empty file, also exists elsewhere in the repository.** A copy of the malware itself on
  another branch or tag still keeps the run from being called done; a copy elsewhere of another file
  that came in with it is named for you to review.
- **`saw fix amend` names the history it could not read for you to review** whenever it stops,
  including when nothing else was left to replace.
- **`saw fix` and `saw fix amend` also remove injected editor settings that hide the terminal and
  debug panels, and an injected `.gitignore` line that ignores the file itself.**
- **`saw guard setup --pr` names what it could not read on the default branch** and does not plan
  the gate without it.
- **`saw fix amend` names any version of a file it could not read for you to review**, and reads
  history as the repository stores it. A clone missing part of its history, or with a branch that
  names a commit it does not hold, is not rewritten; the run says which.
- **`saw audit` checks a cached GitHub token without a keychain prompt, without going online and
  without reading the token.** It looks only at the entry git saves, and says when it cannot tell
  whether git uses the token or could not read where it is kept.
- **saw's git hooks reach the same verdict as `saw scan` for the same repository.**
- **`saw fix amend` no longer calls a run done when it could not confirm the payload is gone.**
  When it cannot tell whether a branch, a tag, a stash, another checkout or your copy of the remote
  still holds what it took out, it finishes the rest of the clean-up and names what it could not
  confirm for you to review. It now also checks every branch, tag, stash and other ref, each
  checkout's own included, and brings your copy of the remote's branches up to date after it
  pushes.
- **`saw scan --history` no longer reports a package installed in your working folder as
  something your history stores.**
- **A file `saw fix amend` removes does not survive the history it rewrites.** The file is taken
  out of every commit that held it, and a run that cannot manage that refuses and names the
  branches still holding it, instead of completing.
- **`saw fix amend` now accounts for a removed file wherever your repository can still reach it.**
  After amending history it reports any remaining place your repository holds a file it removed,
  names each one, and marks the run for review until you have cleared them.
- **`saw fix amend` finishes what `saw fix` began.** Run straight after `saw fix`, it amends the
  infected commits instead of stopping at the checkout `fix` cleaned, and it takes out of history
  everything `fix` repairs, whichever version each commit held: the payload, the launcher files
  and the injected settings, keeping every other setting and every byte around them. Your own
  uncommitted work comes with you onto the amended history, and your checkout is then cleaned and
  your work saved exactly as `saw fix` does; the saved branch is never pushed.
- **A repository that makes git wait no longer holds a scan for minutes.** The scan reports it as
  not read in full and keeps whatever it had already found. Every other repository, however slow,
  is read as before.
- **`saw fix` no longer reports success over a checkout it could not finish clearing.** A file it
  could not read now sends the run for review.

- **`saw fix` no longer calls the run clean because the default branch is.** Your checkout is read
  and reported on its own, and when there was no branch to prepare the run still reports what it
  could not clear there.
- **A checkout `saw fix` could not read in full is never reported as clean**, whatever the branch
  it compares against says.

- **A generated directory is cleared whole on a confirmed infection**, whatever your repository
  commits inside it. Nothing the repository itself says holds that back — name the directory under
  `keep_dirs` if you need it kept, and reinstall or rebuild afterwards.
- **`saw fix` makes every repair it knows in your checkout.** A repair edits only what it must and
  leaves the rest of the file — its comments, its layout and its bytes — as it was. A settings file
  it cannot edit in place is written back whole without the automatic tasks, keeping every other
  setting but not its comments or layout. What it changed is reported beside what it removed.

- **The branch `saw fix` saves your uncommitted work on now holds all of it.** A file you had
  renamed, or one whose name git prints in quotes, could leave the branch unwritten.

- **One file git will not stage no longer costs you the whole branch.** What it would not take is
  counted and named, and everything else is saved.
- **One file saw may not write no longer stops it dealing with the rest.** That path is named and
  sends the run for review; every other one is still acted on.

- **A cleanup no longer removes an installed package after copying a tree it could not read.**
  A directory it was refused permission to read counted as copied; now it stops and says so.
- **A run clears the temporary directories it creates**, and names what it could not. Nothing
  cleared them before, so every run left one behind.
- **`saw fix` works again on a repository where an earlier run was interrupted.**
- **A scan reports more of the committed symlinks that redirect a write somewhere dangerous**,
  including into what git itself runs, into files a Python interpreter executes at start-up, and
  into more of the per-user directories your shell and version managers put on your path. Re-scan
  any repository you rely on.
- **A scan no longer grades everyday symlinks inside an ordinary repository as critical.**
- **A scan now reports the symlinks a repository still stores, and no longer counts one that is in
  the working tree among them.** Re-scan any repository you rely on.
- **A history scan now says when it could not read everything a repository stores.** Treat that
  result as incomplete and run it again.
- **An allowlist rule aimed at a path now applies to what a repository stores too**, not only to
  what is in the working tree.
- **A history scan stays local.** Where it cannot read a repository in full it says so and says
  what to do; `--external` lets it finish the read.
- **A `saw fix amend` refusal now names the commit it could not change**, instead of an object
  you cannot find.
- **`saw fix amend` says when it could not use content you supplied, and names the file.**
- **`saw fix amend` no longer reports a file removed while another copy of it is still in your
  history.** A file that had been committed more than once could keep an earlier copy, and a branch
  could be force-updated that should have been held back for review — so an earlier run that reported
  itself done may not have been, and is worth running again. Removing a file now removes every version
  of it that still carries the payload, and a run that would leave one behind refuses instead.
- **`saw fix amend` now reads the history of every branch it may update, not only your local ones.**
  It updates fetched `origin/*` branches as well as local ones, but looked for the payload only in
  local history — so a copy held on a branch that exists only on the remote, or on one your local
  branch has fallen behind, could be left in place while the run reported the repository clean. It
  now searches both sides of every branch name before deciding anything is gone.
- **`saw fix amend` lists the files it removed accurately.** The removed-files line now names only
  paths a delivered branch actually dropped, not paths on a branch the run had to isolate.
- **When `saw fix amend` hands something back for you to do, it says exactly what and where.**
  Files that need manual recovery are named rather than counted, a confirmed commit it cannot
  resolve reports what the scan saw, and a run that moved branches and could not put them back
  tells you where your original history was saved so you can restore it.

### Changed

- **Three signatures for a known worm have new ids that name no worm:** `known-worm-branding`,
  `known-worm-runner` and `known-worm-name`. An allowlist entry for one of them needs its new id, and code scanning shows
  their findings under the new ids.
- **`saw audit`, `saw harden` and `saw fix amend` say what they found and what to run in plain words.**
  The audit's scope line says what it covers; checks that could not run say so and name the command.
- **What `saw scan` says about what it could not check names the command to run.** The note on a
  repository's history names `saw fix amend` for files still stored with a payload, and a scan of the
  checked-out files names `saw scan --history`. The written report and the SARIF log quote each
  finding's evidence as the terminal does. An allowlist entry that names the `evidence` of a finding
  for hidden or decoded code, for code that wipes files, or for a merge that added files needs the
  new text; until it is updated, the finding is reported again.
- **The SARIF log, `saw scan --json` and the written report describe each finding in the same plain
  words as the terminal.**
- **The written report and the SARIF log describe each finding without naming a worm.**
- **`saw --version`, `saw doctor`, the intro and each command's help say what saw does in plain
  words.** `saw doctor` names the one command to run when a GitHub credential is missing or cannot
  open pull requests.
- **A command refused for its GitHub credential says what it was doing, what the credential must
  be able to do, and the command to run**, as when `saw fix amend` runs without a credential.
- **`saw scan` and the warning from saw's git hooks name each finding by what it is** — such as an
  install script that runs code straight from the internet — and where it is, a merge commit by its
  commit, with a short preview of what was found. The warning lists confirmed findings first and says
  not to start an AI coding assistant in the clone. `saw scan --json` gives each finding's `signature`
  and full evidence for an allowlist entry.
- **The end of `saw scan` is shorter.** A note several repositories share is shown once with the
  repositories it is about, SUSPECT and residue are said in plain words, and the full report is
  pointed at in a few lines, in a folder named by when it was written.
- **`saw harden`'s result says where this machine stands and what to run.** Its first line says
  whether code is still running, which controls are not in place, or that every control is in
  place; each line after it names the command that acts on it.
- **`saw watch` says what is in place and what to run.** `saw watch`, `saw watch status`, the line
  other commands print, its notifications and `saw audit`'s findings say whether `saw watch` is in
  place or what it found, and name the command that acts on it.
- **`saw harden` and the watcher finish sooner.** Every running program is still checked on every
  pass.
- **The intro screen names the verdict rather than an exit code, and `saw hook install` no longer
  suggests switching its hooks off.**
- **`saw scan`, `saw fix` and the hooks use the same config:** the one you name with `-c`, or
  the one you installed the hooks with. A `config/security.yml` in the directory you run from
  is no longer read unless you name it.
- **Repositories you already have get saw's hooks, and keep them current.** `saw hook install`
  also gives the hooks to the repositories you name, your configured local targets or the one you
  run it in. From then on, whenever one of saw's hooks runs, a saw hook missing or out of date in
  that repository is put back; your own hooks are left as they are.
- **BREAKING — nothing is called a quarantine any more.** saw keeps its own files under one `.saw/`
  directory (the fix's backup is `.saw/rollback`), a signature's removal verb is `remove-file`, and
  `saw hook` keeps what it set aside under `saw/set-aside/hooks`. Update `exclude_dirs` to `.saw`
  and any custom signature database.
- **saw says `remove` and `set aside` where it used to say `quarantine`.**
- **On a terminal, `saw fix amend` offers to remove a confirmed commit it could not clean
  automatically, dropping the payload from every commit that carries it.** A commit whose only clean
  version also carries the payload — a poisoned re-add, a merge conflict on the payload — used to
  isolate its branch. Now you can remove it, and saw drops that file from every commit whose version
  of it still carries a payload, back through history, so nothing is left reachable; a clean earlier
  version of the file is kept. It offers this only on a real terminal for a single local repository;
  without a terminal the commit isolates its branch for review, unchanged.
- **The README, the opening docs and `saw --help` lead with what each command does.**
- **On a terminal, `saw fix amend` offers to replace a confirmed file it could not clean with content
  you supply.** For a confirmed payload with no clean earlier version to restore, you can point saw at
  a replacement file; saw scans that content, and only if it is clean puts it in place of the payload,
  keeping the file. Content that still carries a payload is refused and the file is left for review. It
  offers this only on a real terminal for a single local repository.
- **On a terminal, `saw fix amend` offers to restore a clean earlier version of a confirmed file it
  could not clean, instead of only removing it or reporting it.** When a file was clean before it was
  poisoned, saw finds that earlier version on the mainline history, checks it is clean, and puts it
  back in place of the payload — keeping the file rather than deleting it. It offers this only for a
  confirmed payload that has such a version, and only on a real terminal for a single local
  repository; without a terminal the file is reported for review, unchanged.
- **On a terminal, `saw fix amend` offers to remove the files behind a unit it could not remediate
  automatically** — a confirmed payload it could not clean, or a commit whose shape it could not
  model — instead of only reporting them. Removing an un-modellable commit's injected files delivers
  a branch that would otherwise be isolated. Without a terminal these are reported for review,
  unchanged.
- **`saw fix amend` removes a confirmed wholly-foreign file by default; `--remove-foreign` is
  deprecated and ignored.** A file that is entirely the malware's artifact — with nothing legitimate
  to keep — is now removed from history without the flag. A file that ever held a legitimate version
  is still kept.
- **On a terminal, `saw fix amend` asks you about each file it is unsure of, instead of leaving
  them all.** It still removes confirmed payloads by itself; for an unconfirmed file it shows a safe
  preview and what the file arrived with, and keeps or removes it as you choose. It asks only on a
  real terminal for a single local repository — never in CI, a hook, or a remote or parallel run —
  and never removes anything unless you say so.
- **`saw fix amend` cleans the branches it can, instead of refusing everything when one commit
  cannot be fixed.** A commit it cannot safely rewrite — and any branch that reaches it — is
  reported for review, while every other branch is still cleaned and force-updated. The run reports
  itself done only when no confirmed payload is left reachable on any branch it touched.
- **`saw fix amend` removes an injected loader from a file that never had a clean version, instead
  of refusing it.** When the only earlier version of a file also carries the loader, saw excises the
  loader in place across history and keeps the rest of the file — but only when the file is left with
  no confirmed payload of any kind; if anything else remains it is still left for review.
- **A custom signature database states each signature's confidence.** A signature without one is
  refused, and the error names it.

### Removed

- **`prevent/install-hooks.sh` is gone.** `saw hook install` gives every repository saw's hooks.

## [0.11.5] - 2026-10-13

### Fixed
- **`saw harden` no longer stops ordinary programs, and `saw audit` no longer reports them.** On
  Linux it could take programs you rely on, your desktop among them, for code with no file behind it
  and stop them, freezing the machine. When stopping code needs root, your system asks for
  permission with its own prompt, and only from an account that administers the machine; saw never
  asks for a password.

### Changed
- **`saw harden`'s result says where this machine stands and what to run.** Its first line says
  whether code is still running, which controls are not in place, or that every control is in
  place; each line after it names the command that acts on it.

## [0.11.4] - 2026-09-16

### Changed
- **A file that can only be identified by a suspicious name — not by anything in its contents — is now reported as suspicious for review rather than reported as an infection.** A file whose contents are actually malicious is still reported as infected.

### Fixed
- **`saw fix amend` removes what a poisoned merge brought in, not only the payload, and keeps your
  own files.** Files the merge added alongside a payload are removed and named in the result; a file
  your history already holds is never deleted — a poisoned one is restored to its clean version and
  flagged for review.
- **`saw fix` removes the file it flagged, not the whole folder it sits in.** A single flagged file in a shared folder no longer takes the folder's other files with it.
- **`saw fix amend` never restores a version that still carries the payload.** When the only earlier
  version of a file to fall back on is itself still poisoned, saw refuses that file and flags it for
  review rather than completing a run that would leave the payload reachable.

## [0.11.3] - 2026-09-14

### Security
- **The container image carries the current operating-system security updates.** They are applied
  when the image is built, so a base that upstream has not yet rebuilt no longer leaves fixed
  vulnerabilities in the published image.

### Added
- **`saw audit` says when a start-up entry has come back after it was removed.** Something that is
  simply there needs a judgement call before it means anything; something you removed and that is
  there again does not. That is now a finding of its own, separate from the one for an entry that
  is merely new, and it is reported rather than acted on. The audit says it once, when it comes
  back — not on every run afterwards.

### Changed
- **`saw audit` decides what accounts for a start-up entry by where its program is installed.** An
  entry is weighed against the software actually on the machine rather than what it presents itself
  as. Entries that have sat on your machine for a while may be reported for the first time; confirm
  the ones you put there.

### Fixed
- **A gate installed by `saw guard setup` reports what it finds.** It enabled none of the
  reporting, so a finding reached no pull-request comment, no code-scanning alert and no run
  artifact. It also passed the credential under a name the action does not accept, so a configured
  `GH_SECURITY_TOKEN` was not used. Re-run `saw guard setup` on repositories already gated: it now
  repairs the configuration rather than only bumping the pin.
- **`saw guard check` grades how a gate is configured, not only which commit it pins.** A gate that
  discards an input, that holds write access while it merely scans, or that tells nobody what it
  found, previously graded as healthy. Where a repository references the action more than once, the
  check answers for one that actually runs on a change, and reports the worst of those rather than
  the tidiest. What a workflow leaves to be decided when it runs is reported as unknown rather than
  taken as clean.
- **The job that scans no longer has write access to your repository.** Remediation runs in a
  separate job that starts only after an infected verdict.
- **The gate pins the scanner version it installs**, rather than taking whatever is newest when it
  runs.
- **The installed workflow no longer carries comments.** What it installs, what each job may touch,
  and the two repository settings it cannot set for you are in the `saw guard` reference.
- **`saw discard --branch --remote` removes every auto-clean branch on the repository.** It only
  removed the original name, so a later `saw fix` left the branches it published in place.
- **Every command that prints a report now streams, and every one of them takes `--no-stream`.**
  `doctor`, `harden`, `watch`, `search`, `intro`, `completion`, `db status`, `auth`, and the whole
  of `saw hook` printed a finished block instead, so there was nothing to turn off except a pipe or
  `STAYAWAKE_NO_STREAM=1`.
- **`--no-stream` is honoured wherever you put it.** Given before a subcommand — `saw watch
  --no-stream status` — it was accepted and then ignored, so output still animated.
- **`saw hook status` reports instead of printing help.** It had no handler, so it printed the
  `saw hook` help and still exited as though it had answered.

## [0.11.2] - 2026-09-11

### Added
- **`saw fix amend --remove-foreign` removes a confirmed wholly-foreign file from history.** A file
  that is entirely the artifact — with nothing legitimate to keep — cannot be surgically cleaned;
  with this opt-in flag `amend` deletes it from every commit that holds it, across every branch, and
  force-updates them. Without the flag such a file is still reported as needing you, unchanged.

### Changed
- **`saw fix amend` acts with the access the operator actually has.** When the credential is a
  GitHub App token that cannot name itself, amend establishes your authority to rewrite from your
  own `gh` session instead of refusing; and it signs the rewritten commits with the signer
  configured where you run it, rather than requiring that configuration inside the throwaway clone
  it made. A repository whose history is signed is still never rewritten unsigned — when no
  signature can be produced the run refuses and moves nothing.
- **saw's GitHub operations fall back to SSH when HTTPS cannot reach a repository.** Cloning,
  `saw fix --remote`, `saw fix amend` and the guard now try HTTPS with your token first and, if
  that cannot get to the repo (git-over-HTTPS blocked on the network, or the token has no access),
  use your SSH key instead — so they work where they previously failed. HTTPS with a scoped token
  is still preferred whenever it works.
- **`saw fix amend` now removes a confirmed payload that lives in a file, not only one smuggled
  through a past merge.** It rewrites the payload out of every commit that carries it — keeping the
  legitimate edits a file gained after it was infected — and force-updates the branches. When a
  confirmed finding cannot be separated from the file safely, that file is left untouched and the
  run reports it as still needing you, rather than claiming the repository is clean.

## [0.11.1] - 2026-09-10

### Added
- **`saw watch status` says whether this machine is checking itself.** Whether the check is running
  is asked of the system rather than read from the file, because one command stops it without
  changing a byte. It also says when the check is in place but will not start until your next
  login, and when what was checking has been changed.

### Fixed
- **`saw fix` and `saw discard` stop on a path that is not there, instead of acting on everything
  beside it.** A named path that does not exist falls back to its parent while repositories are
  discovered, so one typo reached every repository next to the one you meant. `saw fix amend`
  already refused; all three do now. A glob is unaffected — it may legitimately match nothing.
- **`saw fix amend <path>` checks the credential before it starts, not one repository at a time.**
  Every other acting command refuses up front on a credential that cannot do the work; the local
  amend path did not, so a dead or under-scoped one was met after the run had begun.
- **A refusal names the identity it used.** It reported an internal code where it can say which
  login the credential is and which owner was expected — the one detail that tells you whether you
  are signed in as the wrong account.
- **It no longer says you lack admin when it could not read who you are.** If the login behind the
  credential cannot be read, whether it owns the repository was never established; that now reads
  as unestablished. It still refuses to rewrite.
- **`saw watch` refuses to set up a check that would not survive a restart.** It used to point the
  check at whichever copy of saw was running, including one inside a temporary directory — which
  works until the directory is cleaned up, and then the machine quietly stops checking itself.
- **`saw audit` says when this machine stopped checking itself.** A machine that was set to check
  itself and is not doing so now reads as one that never was; it says so instead.
- **Stopping the check no longer leaves a note saying it is still set up.**
- **Scanning a folder no longer makes a target of every directory the system keeps private.** On a
  Mac, `saw scan ~` reported dozens of them — mail, messages, browser data — each as a failed
  target with its own coverage notes, burying the repositories you asked about. They are counted
  and reported in one line instead. A path or pattern that names one still scans it, and still
  fails closed when it cannot be read.

## [0.11.0] - 2026-09-10

- **`saw audit` checks what a coding agent on this machine may run without asking.** Claude Code,
  the Cursor agent and Codex keep their own standing approvals, and none of them were looked at.
  It reports a risky command an agent may run unprompted, and an agent whose approval step is off
  altogether. An ordinary allowlist is not reported: the command a rule actually invokes is what
  counts, so a rule for `git status` is not read as a rule for a shell.
- **`saw harden` withdraws those approvals.** A risky standing approval is taken out and an
  approval step that was turned off is put back. What you allowed that is not risky stays exactly
  as it is, and `--take-back` restores what was withdrawn.
- **`saw audit` covers every editor of the VS Code family on this machine, not only VS Code.**
  Cursor, Windsurf, VSCodium and other forks are checked the same way, and each finding names the
  editor it is about. An editor installed here that saw does not understand is named in the result
  rather than passed over.
- **`saw harden` corrects the editor settings it used to only report.** The setting that lets a
  folder run a task when it is opened, and the two Workspace Trust settings, are put right in every
  editor it covers. `--take-back` puts back what it can and says what it left.
- **`saw harden` turns off dangerous command auto-approval for chat and agent tools.** A blanket
  "approve everything", a pattern matching every command, and each risky command the audit names
  are set to off, so an agent no longer runs them unprompted. Commands you allowed that are not
  dangerous are left as they are.

### Changed
- **The source no longer carries notes describing what each check looks for.** They shipped in the
  package, and together they read as a map of what the tool does and does not examine.
- **Findings no longer print the file or folder they found.** A report gets read over a shoulder,
  pasted into a ticket and attached to a mail, and every location in it is a map. Each one now says
  what is wrong and what to run.

- **A start-up item this tool placed is still reported when what it runs sits somewhere anyone can
  write.** Recognising its own work stopped one finding too many: a world-writable location is
  where a foothold puts its program, and this tool's name on the file says nothing about that.
- **`saw audit` no longer asks you to confirm the start-up item `saw` itself installed.** A machine
  running `saw watch` reported it every run as a new entry that could not be attributed, which is
  the finding you most need to trust. It is recognised by what it contains, not by its name, so an
  entry at that name this tool did not write is still reported — and so is one that has been
  changed since.
- **A location that holds nothing is no longer graded as a warning.** Two empty directories used
  to corroborate each other into a warning that withheld the credential-rotation all-clear, and an
  npm cache under a temp directory counted even when it held only npm's own files — the layout the
  usual CI images and Lambda set up. They are still listed to review; what actually holds something
  is graded exactly as before.
- **A single location left outside a control is no longer described as several.** The run headline
  said an artifact was in more than one place when one was found, and told you to compare locations
  it had never named. The two now read as what they are. Either still withholds the
  rotation all-clear.

## [0.10.0] - 2026-09-09

### Added
- **`saw watch` keeps this machine checking itself, on macOS and Linux.** It makes a pass over
  what is running from login onward, started again if it stops, and ends code the tool has identified. It never asks for
  a password; what it will not end is left for `saw harden`. It keeps a record of what it saw, so a
  pass can say something has come back rather than repeating the same alarm. `saw watch stop` stops
  it, and leaves anything that is not saw's own alone. `saw harden` puts it in place too, and
  `saw harden --take-back` removes it.
- **Running code is now also checked against the corpus the tool already ships, not only
  judged by its shape.** Code a running process was handed is compared with what the tool
  has already identified, and a match is graded as identified rather than as suspected. What
  was reported before is still reported.
- **`saw harden` puts the scan-on-clone hooks in place as part of hardening.** You no longer have
  to remember `saw hook install` separately. Running it again changes nothing and says nothing — a
  hook already in place is left exactly as it is — and if the hooks could not be put in place, the
  run says the machine is not fully protected rather than passing quietly. A hook that has been
  changed under you is still put back, and the run says so — leaving an unchanged hook alone is not
  the same as leaving a changed one alone.
- **`saw harden` now ends code that is running and never touched the disk.** It used to find such a
  process, print it, and stop — so the more compromised the machine, the less the command did, and
  the control it declined to place is the one that stops the next re-infection. It now captures what
  is running, freezes it so it cannot spawn more, ends it, and proves each one ended before applying
  the control. A run that cannot end all of it still withholds the control and says which part it
  could not reach. What was found is reported as one line with a count, not one line per process.
  Where ending something needs privilege the command does not have, it asks for it — for those
  processes only, once for all of them, and only where there is a terminal to answer on. It does
  not require privilege to run, and it never takes `sudo` from your `PATH`: on a machine that may
  already be compromised, that would hand root to the thing being removed.
- **`saw harden` tells you where you stand and what to do, and nothing else.** It printed a line
  per location with its own explanation, under a headline that said the control was not in place
  whenever any location was skipped — including directories that are simply not on the machine, so
  a run that protected everything it could still read as a failure. It now judges only the
  locations it could act on. No path, no process id, no internal state name and no count of what
  was attempted reaches you: one line for where the machine stands, and one for the thing you can
  do about it.
- **What `saw harden` cannot do no longer costs you what it can.** A process needing a password
  nobody is there to answer, or one belonging to another user, used to stop the command before it
  placed any control at all. Everything it can do now happens, what it could not do is named, and
  the run still fails so nothing reads as finished.
- **Code on the command line is no longer the only shape it recognises.** A program that is no
  longer a file on this disk, and an interpreter handed its program on standard input, are both
  code running with nothing behind it to scan — and neither is a reason to leave it running.

### Changed
- **`saw fix` no longer tells you to get a hardware-backed SSH key.** It could not put that control
  in place, could not check whether you already had it, and said it on every run regardless. What
  it can act on it still says.

### Fixed
- **A scan now reads the installed packages of every project, not only those laid out flat.** Where
  an installer puts the real packages in a store and leaves links behind — which is what `pnpm` does
  by default, and `bun` and `deno` on request — a scan read none of them, so nothing that keys on an
  installed package applied: not the known-malware check, not ghost packages, not lifecycle hooks,
  not the entry-point loader check. The installed tree of a workspace, and any tree the project
  never declared, were not read either. On one real project this is 615 packages where none were
  read before.
- **A package on disk that no lockfile accounts for is now named when it is known to be malicious.**
  It was reported only as a package the lockfile does not explain, at a lower grade, unless an
  advisory database had been downloaded first — so on a fresh install the check that names known
  malware never answered. A package dropped by an install script is exactly that case.
- **The payload is no longer printed.** A finding about running code used to carry the code itself,
  which means what it identifies itself by and the address it talks to went to the terminal, the
  JSON, the SARIF and every saved report. The finding now carries a short fingerprint instead, and
  the code goes to the capture file, where you can hand it to someone deliberately.
- **On a confirmed infection, `saw fix` removes everything a package manager put on disk**, whole:
  every installed tree in the repository, the dependency caches and resolver files a project uses
  instead of one, the lockfiles, and the generated output directories. Whichever package manager
  the project uses, and however many of them, the same holds. Reinstall and rebuild to restore
  them.
- **A lockfile `fix` did not recognise no longer survives a confirmed infection.** `bun` and `deno`
  projects kept theirs.
- **A cleanup that did not finish names what is still there.** Where a confirmed fix could not
  remove something, the run reported the part that succeeded and said nothing about the rest, so an
  incomplete cleanup read as a finished one. A run that did finish says nothing.
- **`fix` does not reach outside the repository it is cleaning.** Anything linked to a location
  outside it keeps what it points at, and directories listed under `exclude_dirs` are untouched.

## [0.9.0] - 2026-09-07

### Added
- **`saw scan` takes a directory or a single file, whether or not it is a repository.** A path you
  name is scanned as given — a folder nobody put under git, or one file you just edited — so
  checking a single script no longer means scanning a whole project. What a named folder or file
  reports is what a scan of the project around it would report about that path. Naming a folder
  that holds repositories still sweeps those, and a path that names nothing on disk — or holds
  nothing that can be read — still stops the run rather than reporting it clean. A scan narrower
  than a repository says what it therefore did not look at, and names any folder its own walk
  skipped.
- **`saw hook repair` puts back the hooks saw installs.** When `saw audit` reports a hook saw
  installed that has since been changed, or something foreign in the directory saw manages, this
  puts every hook saw installs back, in the template directories and in every repository saw has
  seeded, and moves aside what it found in the way. Nothing is deleted: what is moved aside is kept
  with a record of where it came from. A hook counts as back only after it is read back as written.
  A hook of saw's that has been made to name another saw or config is put back as well. The audit
  names the command on that finding, `saw hook status` says when it is needed, and `saw harden`
  names what it found without touching it.
- **`saw audit` now examines the packages installed with `npm install -g`.** They sit outside every
- **`saw audit` enumerates the git hooks that run on your account through a template.** The
  directory `saw hook install` creates, any template directory you configured, and the hooks of the
  repositories saw has seeded are examined like every other start-up location: a hook saw did not
  install is reported when it appears or changes, one that fetches and runs code is reported at
  once, and a hook saw installed that has since been changed is reported at once. An unreadable
  hooks directory withholds the all-clear.
- **A renamed call to a dangerous built-in is reported however the rename is spelled.**

### Changed
- **`saw audit` separates a live foothold from the rest.** A running process holding code that is
  not on disk now leads the report under its own heading, instead of sitting in one list beside an
  editor setting. Nothing else about the finding changes.
- **`saw audit` says less.** The response steps and the repeated rotation warning are shorter, and
  the guidance no longer names one reported variant's service or runner as though it were the only
  shape to look for.

### Fixed
- **A scan that cannot be sure says so in the exit code, not only in a note.** When a path is
  named outside any repository and sits inside a folder the checks key on — `.github`, for one —
  those checks cannot be evaluated from there. That used to be a line of prose beside a `clean`
  result at exit 0, which a CI gate does not read. It is now reported as an incomplete scan. Naming
  the folder the project starts at, or anything inside a repository, is unaffected.
- **A folder the scan could not read no longer passes as clean.** If a directory inside a target
  could not be opened, it was skipped and nothing said so — the run could finish clean, at exit 0,
  with a whole subtree unread. An unreadable file has always been reported that way; a directory is
  now too, and the result names it. The same folder reached through a pattern rather than named
  directly was dropped in silence as well; both now answer the same way.
- **A symlink into a credential store is graded without being read.** A file symlinked from a
  scanned tree into SSH keys, cloud credentials or a shell startup file had its contents read, and
  a preview of them could land in the report, the JSON, the SARIF and a saved report bundle — so
  scanning a project could put key material somewhere it was never meant to go. The link is still
  reported, at the same severity; only the destination is left alone, and the scan says it did.
- **A path or pattern that names nothing no longer reports on whatever sits beside it.** A typo or
  a stale glob (`svc-renamed*`) was answered by the repositories around it, reported under *their*
  names — so a clean result read as "the path I named is clean". Naming nothing now stops the run.
- **A library that matches text with a pattern handed to it is no longer reported as running a
  command.** `axios` was reported this way in every build it ships, so a project that vendors it,
  and a host running a service built on it, saw a suspicious verdict on ordinary code. Over a
  sample of 1,069 ordinary packages this withdrew 102 such reports and added none; that sample is
  four applications of one kind, so it says little about a package unlike them. A file that turns
  decoded data into a running command is still reported.
- **Ordinary code that matches text next to reading base64 is no longer reported as a running
  payload.** A bundled library was reported this way on every run of a host serving edge functions
  locally, and that was enough to report a live foothold on the host, withhold the
  credential-rotation all-clear, and print the incident runbook.
- **`saw hook install` no longer runs a stranger's hook from saw's own directory.** A hook found in
  the directory saw manages that saw did not install was kept and run after saw's; it is now moved
  aside and named. `saw hook uninstall` no longer puts such a hook back under a hook's name.
  repository and, on most installs, outside your home directory, so a repository scan never walked
  them and a wipe of the home directory did not remove them. The locations are worked out the way
  npm itself documents, including the ones a Node version manager owns — every version installed,
  not only the current one — and a package there is reported for what it carries, never for not
  appearing in a lockfile, since no lockfile governs that tree.
- **A command that hits an unexpected error says so, instead of ending in a stack trace.** It names
  what stopped it and never reports a clean result, so a gate reading the outcome cannot mistake a
  failed run for a passed one. A command that stopped before producing any result is also
  distinguishable from one that answered in part.
- **The scan-on-clone cache no longer grows with repositories that were deleted.**
- **`saw hook install` writes into an existing template directory spelled with `~`.** It was
  written under a literal `~` folder in the current directory, where git never looked.
- **A running process is now the first thing `saw audit` reads.** Everything else it examines stays
  where it is; a process does not. It was read after the slower checks, so something that ran only
  briefly could be gone by the time the audit looked at it.
- **A dangerous built-in is recognised by its name as written.** A longer name that merely ends
  in one is no longer reported as a dynamic-execution sink.
- **A renamed dangerous built-in is reported however far from the rename it is called.**
- **`saw harden` names the running process it is waiting for you to capture.** It refused with only
  the fact that something was holding code that is not on disk, so finding out what left you
  searching the process table by hand. It now names it, and what it names cannot rewrite the report
  it appears in.
- **`saw harden` no longer ends with no output when it cannot examine running processes.** Whatever
  stopped that check, the command now says so and says the control was not applied, rather than
  stopping the whole run over one answer it could not get.
- **Browser-automation code is no longer reported as suspicious.** A driver that scripts a
  headless browser was read as carrying a dynamic-execution sink, so it recurred on every scan
  and, on a cleanup, sent a file that needed no review to one.
- **A browser-side token reader is no longer reported as suspicious.** It was reported on every
  scan.
- **A common helper idiom is no longer reported as suspicious.** Both spellings of it are now
  recognised.
- **A damaged launch agent is now judged by what it runs.** One that macOS would still load was
  reported as running nothing, and one that runs nothing untoward could be reported from the text
  around its command.

## [0.8.0] - 2026-09-02

### Added
- **An install hook that runs a coding agent unattended is now reported** — in your own manifest
  and in an installed dependency's. A flag that only asks for an unattended run, without disabling
  approval, is reported for review rather than as an infection.
- **`saw scan --history` reads what the repository still stores** — earlier commits, other
  branches, tags — and reports it as coverage without changing the verdict. It says how many
  stored versions it read, and how many it did not.
- **`saw harden --take-back` removes the controls the command placed.** It removes only those,
  reports anything it did not remove, and leaves a location holding anything as it stands.

### Changed
- **`saw harden` no longer requires root.** Run as yourself it acts where it can and names what it
  did not take; run again with `sudo` to act on the rest, to strengthen what you already hold, and
  to take over a control held by another account on the machine. The result tells you which
  controls root holds and which you hold, and a control it cannot attribute is reported as held by
  another account, never as absent.
- **`saw harden` reports a control as in place only on evidence it confirmed itself.** A location
  it cannot confirm, or could not finish with, is handed back to you — named, writable, and
  counted against the run rather than reported as done.
- **`saw fix` quarantines before it removes.** Packages it could not account for, and generated
  outputs, are copied into the quarantine directory and the copy checked before the original is
  taken; the run says how many there were and names the directory. Removals happen in your working
  tree when the run happens, and the reference page says the same.
- **`saw fix` states what it leaves behind** — cleaning the working tree does not remove the
  payload from the repository's earlier commits, and clones and forks keep their own copy — and
  its review note now points at `saw fix amend` for a commit it cannot change.
- **`saw fix amend` clears every infected commit in one run, and changes only the reported
  paths.** It confirms the payload is actually gone before any branch moves — a repository that
  fails that check is left exactly as it was — and it stops, changing nothing, when a confirmed
  commit is out of its reach or a later commit still carries the payload. History keeps its shape:
  a merge stays a merge, every commit keeps its own author, and commits before the oldest cleared
  one keep their identity.
- **A scan says that it looked at the working tree only**, and names what it did not look at —
  earlier commits, other branches and tags. This is a coverage note; the verdict is unchanged.
- **A task set to run when a folder opens is no longer critical on that alone.** It is reported
  for review, and reaches critical only when the task also hides itself. Nothing stops being
  reported; the grade changes.
- **Guidance after a suspected wipe no longer promises that missing data is recoverable**, and
  says what to do when neutralization cannot be confirmed: image first, and rotate credentials
  anyway. Imaging comes before any write, including `saw fix`.
- **The issue `saw` opens automatically now points at remediation that exists** — `saw fix --pr` —
  and says plainly that the issue closing means the repository scans clean, not that a machine
  which ran the code is clean.

### Fixed
- **Four of the ten scripts a bare `npm install` runs were never read.** All ten are read now.
- **A filename can no longer be made to look like something `saw` said.** Report lines sit where
  only the tool puts them, and the path is still shown exactly as it is on disk.
- **`saw fix` no longer deletes directories you excluded from scanning** — vendored code, fixtures
  and test corpora were being destroyed, with no copy kept. Generated outputs are removed only
  when the lockfile accounts for the installed tree.
- **`saw fix` no longer reports a working tree as clean while a merge finding is still live in
  it.** Files that still carry the payload are restored on the review branch; the merge commit
  stays, and `saw fix` still never rewrites history.
- **`saw fix --pr` publishes the cleanup branch; it does not overwrite a remote ref.** A branch
  that is not fast-forwardable is refused. `saw fix amend` is the act that force-updates.
- **`saw audit` names everything it could not read, and never reports it as clean.** An unreadable
  module, directory or location — including inside an installed application — is named and counted,
  holds the credential-rotation all-clear until you have cleared it, and a bound the audit hit is
  always reported. A run that examined nothing ends UNKNOWN rather than clean, and a crafted entry
  in an application's own directory can no longer stall the run.
- **`saw audit --verify` never reports a scan that did not clear a module as one that found
  nothing.** Only a full read with no markers clears it; anything less says so, says why, and
  names what it did not settle. A module that came back clean now says so — and what that does and
  does not settle. The same holds on the host-artifact surface.
- **`saw audit` no longer withholds the credential-rotation all-clear because macOS protects one
  of its own directories.** Only a location inside an installed application counts against the
  verdict.
- **`saw audit` no longer reports the controls `saw harden` placed as a finding**, and a host
  whose controls are in place is no longer described as unprotected on a `sudo` re-run. A leftover
  location after `saw harden` still holds rotation until it has been inspected.
- **`saw harden` acts only where it was told to.** A location named relative to where the command
  was run is refused, nothing is created above the location it was aimed at, and a location
  something else depends on is left able to be removed.
- **Two host indicators that one command leaves behind no longer read as a live implant.** They
  are still reported and credential rotation is still held — the claim is now that something was
  staged here, not that something is running here.
- **`saw audit` no longer reports active host persistence over a single ordinary file** that is
  reachable under more than one name, which is normal on macOS.
- **On a platform `saw` does not yet cover, checks say so** instead of reporting that they found
  nothing. A Windows run no longer comes back clean over a surface nothing had examined, and
  treats credential rotation as unsafe until you have looked yourself.
- **An unreadable file inside a start-up directory is no longer reported as a clean directory.**
  Every record is certified alongside its directory, including ones reached through a symlink and
  ones a directory deeper.
- **A global git configuration that git itself cannot read is no longer treated as no
  configuration at all.**

## [0.7.0] - 2026-08-25

### Added
- **`saw fix --branch <name>` fixes a branch other than the repository default** (repeatable). The
  named branch is left untouched — the fix is prepared on `saw`'s own branch for you to review, as
  it already was for the default. Naming a branch that does not exist is refused with the reason,
  rather than falling back to the default.
- **`saw` now detects the code loader by what it does rather than by how it is written**, so a
  repacked variant is caught as well as the original. A repository carrying one is reported as
  infected and `saw scan` exits `1`, where such a file could previously be reported as only
  suspicious.
- **`saw fix` can now remediate the files this detects**, restoring the affected config to its
  earlier contents instead of leaving them for manual review.
- **When a loader is found in a working tree on your own machine, `saw scan` says so plainly** — it
  may already have run, so it tells you to treat the host as compromised until `saw audit` says
  otherwise, and not to rotate credentials first. A scan of a remote repository never says this.

### Fixed
- **`saw fix --pr` no longer stalls on a repository whose `security/auto-clean` branch is already
  taken.** The fix branch is now named after the branch it targets — `security/auto-clean-main`,
  `security/auto-clean-develop` — so each base gets its own, and a name held by unrelated work steps
  to a numbered sibling instead of failing. A branch an earlier run created is reused rather than
  duplicated.
- **A push refused by a repository rule is reported as a rule refusal, not as missing access.** It
  no longer sends you to check permissions, and no longer attempts a fork that would meet the same
  rule.

### Changed
- **`saw discard` removes every `security/auto-clean` branch it finds**, including the plain one left
  by earlier versions.
- **The container image no longer ships `pip`.** `saw` installs nothing while it runs. Running `saw`
  is unaffected; if you extended the image by installing packages inside it, build a derived image
  that brings its own installer.
- **`config/security.yml` is now read only for the directory it belongs to.** Acting on a path
  outside the current directory no longer uses that directory's config; name one with `--config` to
  apply it to any other target. A bare `saw scan` and an explicit `--config` are unchanged.
- **`saw` states which config it loaded and how many allowlist rules are in effect**, and states
  when it declined to use one.

### Security
- **The container image is rebuilt on a current base**, so it picks up the operating-system security
  updates published since the last release.

## [0.6.3] - 2026-08-21

### Added
- **Documented where the report goes when a scan is too large for the terminal.** A big sweep prints
  a summary and writes the full per-finding report to a file; the reference now says where that file
  lands with and without `-d`, that its evidence is redacted like any copy on disk, and that a
  temporary one is left for your operating system to clear rather than deleted by `saw`.
- **The documentation is now published as a searchable, versioned site** at
  <https://saw-docs.ndevuspace.com>, with light and dark themes. Every page carries its own summary,
  a shared link previews with a proper card rather than a bare URL, and the site describes itself to
  search engines so its pages can be found without going through the repository first. Because `saw`
  ships pinned releases, each release keeps its own copy of the docs, so a pinned install can read
  the pages that describe the version it actually has; `latest` tracks the current documentation.

### Changed
- **The CLI reference is now one page per command** instead of a single long page — `saw scan`,
  `saw fix`, `saw audit` and the rest each have their own page, alongside pages for remote
  targeting, report sinks and credentials. Existing links into the old page are repointed, and the
  content is unchanged.

### Fixed
- **A `--config` file that does not exist now fails the same way in every command.** `saw scan`
  reported it as a Python traceback; the others each printed their own wording. All five say the
  same thing and exit without scanning.
- **`saw hook` no longer lets a freshly-cloned repository control your terminal.** Scan-on-clone
  printed the names of the files it flagged exactly as the repository wrote them, so a crafted file
  name could erase the warning it was printing.
- **Filed security issues can no longer be reshaped by a repository.** The target and each file name
  in the issue's table are neutralised, so a crafted name cannot turn a row into a link or shift the
  table's columns.
- **`saw fix --remote` no longer reports success for a repository it could not fix.** When the
  credential cannot reach a repo, or the clone fails, the run now exits non-zero and says the repo
  needs review — previously it printed the failure but exited 0, so a script checking the exit code
  believed the repo had been remediated.
- **`saw audit --verify` no longer treats a clean content scan as reassurance.** Finding nothing
  inside an unusual folder does not make it safe — a staging tree holds ordinary packages, and the
  code that used them can be gone from disk — so the folder keeps the same "verify this is yours"
  standing it had before the scan, and the report says how many files it could not read (archives
  and binaries are not opened). A scan that finds worm markers still escalates as before.

## [0.6.2] - 2026-08-17

### Changed
- **`-h` on any command now says what the command is for and shows how it is run.** Every
  subcommand's help opens with a short statement of its purpose — including the safety-relevant
  part, such as that `saw scan` is read-only and its exit code is the verdict, or that `saw fix`
  prepares a branch and pushes nothing on its own — and ends with a handful of real example
  invocations, the everyday one first. The examples are the ones from the CLI guide, so the
  terminal and the documentation agree.

### Fixed
- **`saw hook -h` no longer lists an internal `run` entry**, which appeared as a row reading
  `==SUPPRESS==` and was never meant to be typed by hand.
- **`saw audit` no longer says rotating credentials is safe while telling you to rotate last.** When
  an unusual file or directory is found, the report asks you to confirm it is yours — and it now says
  the rotation all-clear depends on that answer, instead of stating it unconditionally a few lines
  above. Nothing changes for a clean run, for a real incident, or for the exit code.

## [0.6.1] - 2026-08-17

### Changed
- **Local security hygiene says what it found and what to do, and links the rest.** Findings are a
  sentence and a fix; the list of what the audit does not scan moved out of every run and into the
  documentation, reached by a link the report still prints. The caveat that a clean audit is not a
  clean bill of health stays on screen.
- **The CI gate `saw guard setup` installs now pins every action it runs to a commit SHA**, not just
  the scanner. A tag can be repointed at different code after you review it; a commit cannot — and
  the gate job holds write access in your repository. Re-running `saw guard setup` on a repository
  that already has the gate still rewrites only the scanner pin, so an existing workflow is not
  reformatted; the new pins apply to gates installed from now on.
- **The cached-credential finding is much shorter.** It keeps the parts that change what you do —
  that deleting a token a helper is actively serving will log you out, and to confirm you do not rely
  on HTTPS auth before removing one — and drops the background explanation of why storage location
  is not the risk. No check, verdict or exit code changes.

### Fixed
- **`reports_dir` in your config now works.** Setting it is enough to get the report bundle
  written — previously it was silently ignored unless you also passed `-d/--reports-dir`, which
  then overrode it, so the setting could never take effect. `STAYAWAKE_REPORTS_DIR` was ignored the
  same way, which is why a scan inside the container image did not write to the directory the image
  configures for it. Writing reports is still opt-in: with no flag, no environment variable and no
  setting, a scan writes nothing.

## [0.6.0] - 2026-08-16

### Added
- **The home-wipe detector catches four shapes it used to miss**: deleting the home directory through
  a variable it was first assigned to; walking home with `listdir`/`scandir`, which is the most
  common way to do it in Python; splitting the walk and the delete into two functions that are wired
  together at a call site; and deleting with `shutil.rmtree`, Python's standard recursive delete.
- **`saw audit` now checks every location Node loads a global module from**, not just
  `~/.node_modules`: also `~/.node_libraries` and the install prefix's `lib/node`, resolved from your
  environment on macOS, Linux and Windows alike. A module tree staged in any of them used to be
  invisible while the same tree one directory over was reported. All are graded identically,
  including the rule that only a directory counts.
- **An evil-merge finding now says whether the introduced content is still in your working tree.**
  A merge that smuggled a payload and one whose payload was deleted afterwards need different
  responses. A file that changed since the merge is reported as **unverified**, never as removed —
  the introduced lines may still be inside it — and a deleted path still notes that the content
  remains in history and in any fork.
- **`saw scan` now catches a merge commit that was edited by hand where git merged cleanly.** If a
  file merged without conflict, git's result is fixed — a different result means somebody changed it
  while merging, which no branch's diff shows and no pull-request review renders. This is reported
  on its own, where previously it was missed unless the edit also matched a signature.

### Changed
- **Findings say the same things in fewer words.** The audit's guidance was carrying background a
  developer does not need mid-incident; every claim, warning and instruction is unchanged, including
  the credential-rotation warning, which still appears at every point where you might rotate. The
  longest finding lost more than half its length.
- **`saw scan` no longer prints a matched payload as clean, pasteable text.** A match in a scanned
  file is now shown as a fingerprint with a bounded preview — long enough to recognise a false
  positive, not a copy of the payload. Findings whose evidence is saw's own explanation are shown in
  full, unchanged, and `--json` still carries the complete snippet for tooling.
- **The container image now installs its dependencies from a hash-pinned lock** rather than
  resolving them fresh at build time. Two builds of the same commit now produce the same image, and
  a package whose contents do not match the recorded hash is refused rather than installed. This
  does not change what `pip install stayawakebot` gives you — the package's own dependencies are
  unchanged and remain unpinned.
- **What matters most is now listed first in every report.** `saw audit` shows a live foothold above
  a credential exposure above everything else, instead of the order the checks happen to run in; and
  the saved report bundle lists infected repositories before suspect and clean ones, which it did not
  order at all before. The scan table is unchanged — the rest now matches it.
- **A scan no longer takes every CPU core.** It leaves one free, so the machine stays responsive
  while a scan runs, and it sizes itself from the CPUs the process is actually allowed to use — so
  running inside a container with a CPU limit no longer starts workers for the host's cores. Pass
  `-j N` to choose the number yourself; that is unchanged.
- **The incident runbook now offers to image the disk before the step that rebuilds the host**, and
  says when deleted content is still recoverable. Rebuilding, and ordinary continued use, overwrite
  it.
- **`saw audit` now prints the recommended fix for an unverified persistence surface.** It previously
  reported that rotation was unsafe without printing what would resolve it.

### Fixed
- **The package works on Python 3.11 again.** A report-rendering module could not be imported
  there, so anything that printed a finding failed. Python 3.12 and later were unaffected.
- **Saved reports no longer keep advisory evidence in full.** Findings were redacted before writing;
  advisories were not, so the saved bundle held text the sink promised it would not.
- **`saw scan` no longer lets a scanned repository control your terminal or your CI log.** The
  matched snippet and the file path were printed unchanged, so a crafted file name or file content
  could retitle the window, clear the screen, or emit text a CI system reads as its own
  instructions. Both are now neutralised while still being shown, matching the fix already applied
  to `saw audit`.
- **The container image is published again.** The 0.5.2 image was not pushed: its digest-pinned
  base carried newly-fixed vulnerabilities, and the release's vulnerability gate correctly
  refused to publish. The base image is updated. `pip install` was unaffected — only the
  container is new here.
- **`saw scan` no longer calls a project infected because two unrelated things appear in one file.**
  A file that listed your home directory in one place and deleted something entirely different in
  another was reported as a home-directory wipe — a dotfile manager, or an editor bundle whose
  documentation happened to contain both. The two now have to belong together.
- **`saw scan` no longer reports ordinary HTTP-parsing code as infected.** Writing the DEL character
  by its numeric code is ordinary JavaScript, so any RFC 7230 control-character table matched a
  malware loader fingerprint at the tier that asserts malware — failing a CI gate on a vendored
  bundle. The fingerprint now requires the characters to be assembled and then executed nearby, which
  is what distinguishes a string shuffler from a character table. Real loaders are detected exactly as
  before.
- **`saw audit` no longer reports a hardened host as a compromised one.** Prevention guidance in
  circulation tells operators to make `~/.node_modules` a non-directory so a worm cannot stage there.
  The audit described that location as "an npm tree" but accepted anything present, so following the
  advice created the very indicator, which could combine with one other weak signal into a warning
  that withheld the credential-rotation all-clear. A real directory there is reported exactly as
  before.
- **The explanation offered for that finding named a command that cannot produce it.** It blamed a
  manual `npm install` in your home directory, which creates `~/node_modules` — without the dot — so
  the one route a user had to clear the finding themselves pointed at a path the audit never checks.
- **`saw scan` no longer treats code written in a comment as code that runs.** A file was reported as
  obfuscated for containing a comment such as `// never use eval() here`, or a commented-out line —
  a warning against the thing read as the thing. Code is still read exactly as before, including
  constructs assembled inside string literals.
- **`saw scan` now sees code written inside a template literal's `${...}`.** Anything spliced into a
  template was being read as text rather than as code, so a decoded payload handed to a shell that
  way went unreported while the same payload joined with `+` was caught. Both are now detected, and
  ordinary templates — building a URL, a command with a variable, a styled component — are still
  clean.
- **`saw scan` no longer reports ordinary front-end code as obfuscated.** Reading a JWT or a data URI
  with `atob` was treated as executing code, and any list of nine or more numbers — icon sizes, a
  colour table — was treated as a smuggled string. Both now need the step their names imply: a decode
  counts when the file also runs a command, and a number list counts when something consumes it as
  character codes. Packed loaders and character-code strings feeding `eval` are detected exactly as
  before.
- **The release pipeline blocked on vulnerabilities it was configured to ignore.** The container
  vulnerability gate is meant to stop a release only for a fixable critical or high finding, but it
  was rejecting releases over low, medium and unrecognised ones — the `0.5.2` release was blocked
  with no critical or high finding at all. The gate now applies the severity it documents, and the
  full scan report is still published for every release.
- **`saw scan` no longer reports an ordinary merge as an attack when the branches have no common
  ancestor.** Merging two unrelated histories has no clean three-way merge to compare against, and
  every file the other side brought in was being reported as introduced by the merge — one such
  merge produced 18 findings and marked the repository infected. Such a merge is now judged on its
  content alone, and a merge that introduces no new content is not a finding.
- **`saw audit` now finds shell start-up files that are not kept in your home directory.** A
  configuration under `$ZDOTDIR`, or a `fish`/`nushell` config in `~/.config`, was neither examined
  for a planted start-up line nor counted when the audit decided whether it had a persistence surface
  to certify — so on those setups a line that runs on every new terminal went unreported, and an
  in-use account could be described as having nothing to examine. `fish`'s `conf.d` drop-in
  directory, which is sourced on every start, is now read as well.
- **`saw audit` no longer reports a host whose persistence locations are all missing as "enumerated
  and clean".** When every location the audit certifies is absent, nothing was actually examined, so
  the run now ends **UNKNOWN** and withholds the rotation all-clear (exit `3`) instead of stating that
  rotating credentials is safe. **This is the expected state on a new account, a container or a CI
  image** — the report says so, and says what to check; it is also what a destroyed home directory
  looks like, and the two cannot be told apart from disk. Windows is unaffected.
- **`saw audit` no longer cuts a finding's detail or its recommended fix short.** Long text was
  silently truncated at a fixed length, so a report listing several unreadable locations named only
  the first two and the credential-rotation warning could stop mid-sentence.
- **`saw audit` now certifies the fish shell's startup file, which it already read.** A `fish`-only
  account was scanned for a planted start-up line and then described as having no shell startup file
  at all.
- **`saw audit` no longer describes a surface it read as one it could not read.** The verdict, the
  scope note and the report's opening line said a location had been unreadable even when every
  location had been read and none existed, sending a reader looking for something that was not there.

### Security
- **`saw audit` no longer lets a discovered file path reach a copy-pasteable command unchanged.** One
  removal command named the configuration file it had found, and that name is not always chosen by
  you — so a crafted one could put terminal control sequences, or text a CI system reads as its own
  instructions, into a block you are invited to paste. The name is now neutralised while still being
  shown, and the command stays usable.

## [0.5.2] - 2026-08-14

### Added
- **A security policy** (`SECURITY.md`) with a private reporting address, so a vulnerability in the
  scanner can be reported without opening a public issue. **saw@ndevuspace.com** is also now the
  contact for commercial licensing and the package's author address.

### Changed
- **The README now leads with what `saw` is for** — hunting self-propagating supply-chain packages —
  and with `saw guard`, which writes and maintains the CI gate for you. The uptime sentinel is
  documented further down, since it is independent of `saw` and shares only the packaging.

### Fixed
- **The README's CI gate example used an input the Action does not accept** (`fail-on-findings`),
  so the line was silently ignored by anyone who copied it. The example is now a working
  configuration taken from a repository running it, with every action pinned by commit SHA.

### Security
- **`saw audit` no longer lets a filename it discovered control your terminal or your CI log.** Names
  in world-writable directories are chosen by whoever wrote the file, and the audit report printed
  them unchanged — so a crafted name could clear the screen, retitle the window, scroll a real
  finding out of view, or emit text a CI system reads as its own instructions. The report now
  neutralises those sequences while still showing the name. Copy-pasteable commands are unchanged.

## [0.5.1] - 2026-08-14

### Fixed
- **`stayawake-health-check` did not perform its checks unless `--fail-on-unhealthy` was passed.**
  A run without the flag reported success without contacting anything, so scheduled monitoring
  invoked that way recorded no results — re-check your coverage. The check now always runs, and the
  flag decides only the exit code.
- **`saw audit` now judges a start-up program by who signed it, not merely by whether its signature
  is intact.** Some binaries were accepted as properly signed when they should not have been, and
  separately, genuinely signed third-party applications could be reported as unsigned — making
  ordinary software look unaccountable. Both are corrected.
- **The README's quick-start scan command did not work.** It passed `--local`, a flag removed in
  0.1.6 — local is the default and `--remote` is the scope toggle — so following the README produced
  `unrecognized arguments: --local`. The README now leads with the security sentinel and shows
  commands that run.
- `saw audit`'s scope note no longer refers readers to a document that is not published.

## [0.5.0] - 2026-08-14

### Fixed
- **`saw audit` no longer misses a start-up entry whose interpreter is capitalised, or whose payload is named after one.** An entry running the standard python.org build of Python — whose executable is capitalised — was reported as nothing at all, however suspicious its payload; and a payload file named after an interpreter, such as `node.something.js`, was never read for content. Both are fixed, and a container command written with different capitalisation is again recognised as running elsewhere rather than on this host.
- **`saw audit` no longer stops reading a start-up script partway through, and no longer reports an agent that creates a temporary file as active persistence.** A start-up entry could contain shell that caused the rest of it to go unexamined, so anything after that point was never reported. Separately, an entry that made a temporary file in the ordinary way — the idiom stock system scripts use — could be reported as active host persistence, withholding the rotation all-clear and exiting `3`. Both are fixed, and `saw audit` now also reports payloads run through a shell trap or a process substitution.
- **`saw audit` no longer reports ordinary system agents as host footholds, and no longer misses a multi-line start-up script.** An agent running `tar`, `sort`, `du` or a config-file service with a `-c` option could be reported as active host persistence — withholding the rotation all-clear and exiting `3` — while a start-up entry whose shell script spans several lines was reported nothing at all. Both are fixed, and entries launched through `env`/`sudo` wrappers are now read correctly rather than skipped.
- **`saw audit` now catches a start-up entry that runs a scratch-directory payload with no punctuation in front of it**, such as a systemd `ExecStopPost=/bin/sh -c '/tmp/x &'`. It was reported only when a shell operator preceded the path.
- **`saw audit` no longer reports a start-up entry as an unattributable foothold on ordinary code.**
  A shell-shaped check was being applied to payload text written in other languages, where the same
  punctuation is routine — a JavaScript template literal, a default value, a comment. Signed,
  package-installed software could be reported as active host persistence, which withholds the
  rotation all-clear and exits `3`. Detection of the real shapes is unchanged, including start-up
  entries that run code from a world-writable scratch directory.
- **`saw audit` now says that it does not look for Windows start-up entries.** Persistence
  enumeration covers macOS and Linux user-scope locations only, so on Windows the audit finds no
  start-up entries because it examines none — not because there are none. It previously reported that
  silently, which reads as a clean host. The scope note names the gap on every platform, and on
  Windows the report no longer claims to have read a persistence surface. Presentation only: no new
  finding, and the verdict and exit code are unchanged.

- **An audit check that could not be completed no longer looks like an ordinary review note.**
  When `saw audit` cannot fully read the persistence surface it withholds its all-clear and says so
  — but that "could not establish this" state was rendered identically to a low-priority nudge, so a
  run that deliberately declined to certify could be read at a glance as a clean one. It is now
  visually distinct from both a nudge and an act-now warning. Audit rows also align consistently,
  which they previously did not across the two markers.
- **`saw scan` no longer reports INFECTED on published, benign packages.** A loader fingerprint
  collided with ordinary minified code, so vendoring a large published bundle — or running
  `--deep` on a project that depends on one — could fail your scan with an infected verdict and a
  non-zero exit. If a scan failed on a dependency you had no other reason to doubt, re-run it. The
  detection that catches this worm family is unchanged, and remediation is unaffected: a partially
  cleaned file that still carries loader code is still refused as "fixed".

### Added
- **A new confirmed indicator for the same worm family**, covering a marker the earlier fingerprints
  missed.

## [0.4.1] - 2026-08-11

### Fixed
- **`stayawake-health-check` failed on startup instead of running its checks.** If you run it on a
  schedule, its results were not being recorded — re-check your monitoring coverage. It now runs
  normally.

### Removed
- The `--reports-dir` flag on `stayawake-health-check`. The sentinel has written no report files
  since 0.1.8, so the flag had no effect.

### Changed
- **The availability status issue is now filed only where you configure it.** Set
  `settings.alert_repo: "owner/name"` in the health config; there is no default. With it unset no
  issue is written, while the check still runs, still prints results, and still sets its exit code.
- Documentation reorganised: the public repository carries product documentation. Install, usage,
  configuration, the CLI reference and licensing are unaffected.
- `saw audit` states the boundary of what it examined, so a clean result is not mistaken for a
  whole-host all-clear.
- This changelog now follows the Keep a Changelog standard. Released versions, dates and compare
  links are unchanged.

### Security
- Bumped the pinned self-scan engine used by the CI gate and the release self-scan to current `main`,
  so both validate against the same scanner that ships.

## [0.4.0] - 2026-08-04

### Added
- **`saw audit` reports whether credential rotation is safe**, and exits `3` when it is not, or could
  not be verified. `3` is additive and distinct from infected (`1`) and error (`2`); every existing
  zero/non-zero consumer still fails safe.
- **`saw audit` reports start-up entries it cannot attribute to installed software**, and background
  agents that re-run on a schedule — including ones whose network destination is otherwise ordinary.
  Disabled on ephemeral and CI hosts.
- **`saw scan` detects payloads that delete the user's home directory**, reported distinctly
  according to whether the deletion is recoverable, since that is the first question after a wipe.
  Covers POSIX shells, Windows batch and PowerShell.
- **`saw fix` can recover a file introduced by an evil merge.** The recovered version is never
  applied automatically — it lands as a review-required change the operator must approve.
- `saw scan` clean output notes that a repository scan is not a host all-clear.

### Changed
- Evil-merge findings are graded by the strength of their corroboration; the strongest are now
  reported as confirmed rather than suspicious. The same merges and paths are flagged as before.
- An evil-merge finding now gives history guidance — naming the commit and the files it introduced —
  rather than offering a file edit. `saw fix` never rewrites history.
- Where environment affects how a destructive finding should be read, the finding says so. Severity,
  verdict and exit code never vary with environment.

### Fixed
- `saw fix` no longer reports a repository "already clean" when its only findings were heuristic. It
  lists them and defers to review. Exit code unchanged, and heuristics are still never auto-fixed.

## [0.3.1] - 2026-08-03

### Fixed
- `saw hook` clone and pull warnings state explicitly what to avoid until the code is trusted, and
  show progress so a scan never looks stuck.

## [0.3.0] - 2026-08-03

### Added
- **`saw hook` — scan on clone.** `saw hook install` seeds git's template directory so future clones,
  pulls, branch switches and rebases are scanned before you install dependencies, build, or open the
  repository in an editor. A clone scans the full tree; an update scans only what changed. It is
  read-only and offline, warns rather than modifies, and can never break a git command. It uses the
  packaged signatures and your own allowlist — never one supplied by the repository being scanned.
  `saw hook uninstall` reverses it, `saw hook status` shows state, `SAW_HOOK_DISABLED=1` disables it
  per shell, and `SAW_HOOK_TIMEOUT` (default 60s) bounds it — a scan that times out reports the tree
  unverified, never clean.

## [0.2.0] - 2026-08-03

### Added
- **`saw scan -j/--jobs N` scans concurrently.** A multi-repository sweep scans several repositories
  at once, and a single large repository splits its files across workers. The default is `auto` — a
  small scan stays sequential, a large one uses one worker per core. `-j 1` forces sequential;
  `settings.jobs` sets the default and `settings.parallel_min_files` the floor. Results are
  byte-identical whether run with one worker or many, a failed worker still fails the scan closed,
  and `Ctrl-C` stops in-flight work immediately.
- `saw fix` and `saw guard` accept `-j/--jobs N` for multi-repository sweeps, with the same defaults
  and guarantees. `saw audit` is excluded — it has no multi-repository sweep.

### Changed
- **Scans are substantially faster with identical results** — roughly 1.9× on a 2,000-file tree, and
  it compounds with `-j`. No new flags.
- Scan progress is a live board when running concurrently. Piped, CI and `--no-stream` output is
  unchanged.

## [0.1.19] - 2026-08-02

### Changed
- **GitHub App authentication works on a base install**, with every install method; the optional
  `pyjwt[crypto]` extra is no longer needed and has been removed.
- `saw auth` output is formatted consistently with `saw audit`.

### Fixed
- A GitHub App now works across every account and organisation it is installed on, not only the
  personal account.

## [0.1.18] - 2026-08-02

### Added
- `saw guard setup` installs a complete CI gate: it scans, opens a single rolling fix pull request on
  an infected verdict, and raises a self-closing issue when the pinned scanner drifts.

### Changed
- The App registration flow binds an anti-CSRF nonce.
- Push-failure messages distinguish a bad credential from a missing permission.
- Untrusted paths are sanitised when displayed.

## [0.1.17] - 2026-07-31

### Added
- `saw auth app register` — register and manage a StayAwakeBot GitHub App.
- `saw doctor` reports GitHub App readiness.

### Fixed
- `saw auth` no longer crashes on a default install without the optional App extra.
- A repository-access denial is reported as such, rather than as missing write scopes.

### Security
- The GitHub App private key is no longer written with a window in which it is readable by others.

## [0.1.16] - 2026-07-23

### Changed
- A long result no longer floods the terminal. Lengthy scans show a summary dashboard on screen and
  write the full detail to a report file, whose path is highlighted.

## [0.1.15] - 2026-07-21

### Added
- `saw scan --deep` content-scans installed dependency code. Opt-in, because it adds time on a large
  dependency tree.
- `saw scan` tells you how to fix a flagged dependency, not just that it is flagged.
- `saw audit` detects a cached GitHub credential on Linux and Windows, not only macOS.
- `saw audit` flags two further editor auto-execution surfaces.

### Changed
- `saw audit`'s cached-credential finding explains what it does and does not mean, rather than
  implying the credential should be removed.

### Fixed
- Base64 tokens, key arrays and inlined assets are no longer flagged as packed payloads.
- A non-regular file in a scanned repository can no longer hang a scan.

### Security
- `saw`'s own file write and delete paths are hardened against symlink write-through.

## [0.1.14] - 2026-07-20

### Added
- `saw guard check` verifies a repository's CI gate; `saw guard setup` installs or updates it.
- `saw audit --verify` content-scans a suspicious host artifact.
- `saw scan` flags a repository that ships a write-redirect symlink.

### Changed
- `saw guard check` and `saw guard setup` discover and sweep repositories like `saw scan` and
  `saw fix`.
- `saw audit` right-sizes its incident-response guidance to the evidence, and describes weak
  indicators honestly rather than accusingly.
- `saw audit`'s report is easier to read.

### Fixed
- `saw guard --remote` no longer blames your token when a repository simply has no CI.
- `saw guard setup --pr` opens pull requests instead of silently doing nothing.
- `saw guard` recognises a gate installed by any mechanism, and no longer overwrites an existing one.
- `saw audit --repo` no longer reports a protected repository as unguarded.
- `saw guard` is documented alongside the other commands.

## [0.1.13] - 2026-07-15

### Added
- The scanner recognises further dynamic code-execution forms, reported as heuristic signals so they
  inform without failing CI or triggering remediation.

### Fixed
- `saw fix` no longer reports a fix it did not make when commit signing fails.

## [0.1.12] - 2026-07-15

### Added
- `saw fix` shows per-finding manual-review guidance rather than only a count.

### Security
- Updated the container base image for a fixable CVE, so the published image builds again.
- `saw fix` recovery no longer drops legitimate code that shared a line with a payload.
- Hardened what `saw fix` recovers from, and the check that the result is payload-free.

## [0.1.11] - 2026-07-12

### Added
- A first-run welcome, plus a `saw intro` tour.

## [0.1.10] - 2026-07-11

### Fixed
- `saw fix --pr` and `--remote` work under GitHub Actions with the default `GITHUB_TOKEN`.

## [0.1.9] - 2026-07-10

### Changed
- Relicensed to AGPL-3.0-or-later with a commercial option, from v0.1.9 onward. Releases up to and
  including v0.1.8 remain MIT.

## [0.1.8] - 2026-07-10

### Added
- Dependency CVE advisories as part of a plain scan, never gating.
- `saw db update` and `saw db status` — an offline advisory corpus with integrity checking.
- Dependency auditing across several more ecosystems, including PyPI, with version-range matching for
  substantially wider coverage.
- Audits the installed dependency tree, not only the lockfile, and detects tampered installed Python
  packages.
- `saw scan -x`/`--external` — the one opt-in that leaves the offline sandbox.

### Changed
- Python virtual environment directories are treated as generated context, like `node_modules`.
- Repositories with no dependency files scan about 10s faster.
- `saw audit` streams progress like `saw scan`.
- The CLI guide was rewritten for scannability.

### Removed
- The availability sentinel's file-based reporting.

### Fixed
- A stale advisory cache no longer reports as tampered.
- An editor auto-run setting is matched against its real value.

### Security
- `saw scan` fails closed when a target cannot be scanned; it previously failed open.
- Fixed a pathological regular-expression case in which a crafted repository could hang the scanner.
- Added detection for malicious upstream dependencies, planted OS-service persistence, self-hosted
  runner persistence, planted or impersonated CI workflows, malicious npm lifecycle hooks, AI agent
  auto-run configuration, host drop-file artifacts, invisible-character concealment, and the known
  worm's exfiltration and persistence stage.
- Opt-in build-output scanning.
- Incident-response guidance rotates credentials last.

## [0.1.7] - 2026-06-30

_No user-facing changes were recorded for this release._

## [0.1.6] - 2026-06-30

### Added
- `saw fix` — remediate on a branch, with `--pr` to publish; `saw discard` — undo a fix.
- Discoverable remote targeting, and result presentation for large fleets.

### Changed
- `saw scan` is read-only: detection only.

### Removed
- `saw scan --fix`, `--apply` and `--pr` — remediation is now `saw fix` and `saw discard`.
- `saw scan --local` and `--local-only` — local is the default, and `--remote` is the scope toggle.

### Security
- Remediation recovers a payload-carrying file from its last clean committed version, or defers to
  manual review with the exact command to run. It never edits a source file surgically, so a fix
  cannot leave broken code. Originals are backed up, and a fix pull request aborts rather than open
  over a still-infected tree.
- The GitHub API verifies TLS against a bundled CA set, API errors go to stderr only so they never
  pollute a report, and the API is pre-flighted before any push.

## [0.1.5] - 2026-06-29

### Added
- A readable terminal report; `saw scan` is terminal-first.

### Changed
- `saw scan`'s exit code is the verdict, unconditionally.
- Security reports are no longer committed into the repository.

### Removed
- The `saw run`, `saw report` and standalone `saw alert` verbs. `scan` renders to the terminal and
  `--alert` pushes the durable record in the same pass.
- The legacy `stayawake-security-*` console scripts. `saw` is the only local security surface; the
  `stayawake-health-*` scripts are unchanged.

### Security
- A report written to disk stores a fingerprint rather than the raw payload; full evidence appears
  only on the live terminal.

## [0.1.4] - 2026-06-25

_No user-facing changes were recorded for this release. The unified `saw` CLI first shipped here and
is described under 0.1.5._

## [0.1.3] - 2026-06-25

### Changed
- Minimum Python lowered to 3.11.
- Health alerting keeps one self-updating issue per project: it names the failing dimension (status,
  latency, keyword or TLS), comments only on state transitions, and closes the issue on recovery
  after a configurable debounce.

### Fixed
- A completed scan no longer crashes when the reports directory is unwritable — for example a
  read-only or another user's bind-mount. The verdict is the exit code and report persistence is
  best-effort, so it warns and falls back to a temporary directory.

## [0.1.2] - 2026-06-25

_No user-facing changes were recorded for this release._

## [0.1.1] - 2026-06-25

### Added
- A container image on GHCR.
- The public GitHub Action moved to its own repository,
  [`Ndevu12/SAW_GUARD`](https://github.com/Ndevu12/SAW_GUARD).

### Changed
- Distribution renamed to `stayawakebot` on PyPI. The import package and console scripts are
  unchanged — only `pip install <name>` differs.
- Minimum Python lowered to 3.13.

## [0.1.0] - 2026-06-19

Initial public release: Health sentinel (uptime monitoring) and Security sentinel (supply-chain worm
detection, remediation, prevention) under one `stayawake` package.

[Unreleased]: https://github.com/Ndevu12/stayAwakeBot/compare/v1.3.0...HEAD
[1.3.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v1.2.2...v1.3.0
[1.2.2]: https://github.com/Ndevu12/stayAwakeBot/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/Ndevu12/stayAwakeBot/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/Ndevu12/stayAwakeBot/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.20.1...v1.0.0
[0.20.1]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.20.0...v0.20.1
[0.20.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.18.3...v0.19.0
[0.18.3]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.18.2...v0.18.3
[0.18.2]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.18.1...v0.18.2
[0.18.1]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.18.0...v0.18.1
[0.18.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.17.7...v0.18.0
[0.17.7]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.17.6...v0.17.7
[0.17.6]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.17.5...v0.17.6
[0.17.5]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.17.4...v0.17.5
[0.17.4]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.17.3...v0.17.4
[0.17.3]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.17.2...v0.17.3
[0.17.2]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.17.1...v0.17.2
[0.17.1]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.17.0...v0.17.1
[0.17.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.13.1...v0.14.0
[0.13.1]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.12.3...v0.13.0
[0.12.3]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.12.2...v0.12.3
[0.12.2]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.12.1...v0.12.2
[0.12.1]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.12.0...v0.12.1
[0.12.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.11.4...v0.12.0
[0.11.5]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.11.4...v0.11.5
[0.11.4]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.11.3...v0.11.4
[0.11.3]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.11.2...v0.11.3
[0.11.2]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.11.1...v0.11.2
[0.11.1]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.11.0...v0.11.1
[0.11.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.6.3...v0.7.0
[0.6.3]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.5.2...v0.6.0
[0.5.2]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.19...v0.2.0
[0.1.19]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.18...v0.1.19
[0.1.18]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.17...v0.1.18
[0.1.17]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.16...v0.1.17
[0.1.16]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.15...v0.1.16
[0.1.15]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.14...v0.1.15
[0.1.14]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.13...v0.1.14
[0.1.13]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.12...v0.1.13
[0.1.12]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.11...v0.1.12
[0.1.11]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.10...v0.1.11
[0.1.10]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.9...v0.1.10
[0.1.9]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.8...v0.1.9
[0.1.8]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/Ndevu12/stayAwakeBot/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Ndevu12/stayAwakeBot/releases/tag/v0.1.0
