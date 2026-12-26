//! Tests that a replayed pull and git's own pull, run on twin copies of a checkout, leave the same
//! branch, commits, refs, index, files and operation state, and stop at the same place.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_git::governed::pull::{UNKNOWN_GIT_VERSION, tracking_branch};
use saw_git::governed::reproduce::reproduce;
use saw_git::governed::{ReplayedCommand, Replayed, locate, replay_with};
use saw_git::{Folders, Git};
use saw_platform::programs::{self, Invocation};
use saw_platform::sandbox::{Isolated, plant_program};

const STATE_FILES: [&str; 9] = ["MERGE_HEAD", "MERGE_MSG", "MERGE_MODE", "AUTO_MERGE", "SQUASH_MSG", "ORIG_HEAD", "REBASE_HEAD", "CHERRY_PICK_HEAD", "FETCH_HEAD"];
const FAKE_SSH: &str = "#!/bin/sh\nfor last; do :; done\nexec sh -c \"git ${last#git-}\"\n";

/// A checkout cloned from an upstream it fetches over a local stand-in for ssh, pulled twice: by
/// git itself in a copy of the checkout, and by saw's replay in its holding copy.
struct TwinPulls {
    isolated: Isolated,
    git: Git,
    upstream: PathBuf,
    open: PathBuf,
}

impl TwinPulls {
    fn new(name: &str) -> TwinPulls {
        let isolated = Isolated::new(name).unwrap();
        let ssh = isolated.folder("bin").unwrap().join("fake-ssh");
        plant_program(&ssh, FAKE_SSH, 0o755).unwrap();
        let mut env = isolated.sandbox().env().os_variables().clone();
        env.insert("GIT_SSH_COMMAND".into(), ssh.into_os_string());
        env.insert("LC_ALL".into(), "C".into());
        env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let git = Git::new(folders, env);
        let upstream = isolated.folder("upstream").unwrap();
        let open = isolated.folder("open").unwrap();
        let twins = TwinPulls { isolated, git, upstream, open };
        twins.must(&twins.upstream, &["init", "-q", "-b", "main"]);
        twins.identify(&twins.upstream);
        twins.write_commit(&twins.upstream, "kept.txt", "one\ntwo\nthree\n");
        twins.must(&twins.open, &["clone", "-q", &twins.upstream.to_string_lossy(), "."]);
        twins.must(&twins.open, &["remote", "set-url", "origin", &format!("ssh://localhost{}", twins.upstream.to_string_lossy())]);
        twins.identify(&twins.open);
        twins
    }

    fn run(&self, folder: &Path, args: &[&str]) -> programs::Finished {
        let invocation = Invocation {
            program: saw_git::real_git(&self.git.inherited).expect("git is on PATH"),
            args: args.iter().map(|arg| arg.to_string()).collect(),
            env: self.git.inherited.clone(),
            cwd: Some(folder.to_path_buf()),
            timeout: Duration::from_secs(60),
            ..Invocation::default()
        };
        programs::run(&invocation).expect("git ran")
    }

    fn must(&self, folder: &Path, args: &[&str]) -> String {
        let done = self.run(folder, args);
        assert!(done.succeeded(), "git {args:?}: {}", String::from_utf8_lossy(&done.stderr));
        String::from_utf8_lossy(&done.stdout).trim().to_string()
    }

    fn identify(&self, repo: &Path) {
        for (key, value) in [("user.name", "Operator"), ("user.email", "operator@example.invalid"), ("commit.gpgsign", "false"), ("gc.auto", "0")] {
            self.must(repo, &["config", key, value]);
        }
    }

    fn write_commit(&self, repo: &Path, name: &str, text: &str) {
        fs::write(repo.join(name), text).unwrap();
        self.must(repo, &["add", name]);
        self.must(repo, &["commit", "-q", "-m", &format!("writes {name}")]);
    }

    fn known(&self) -> BTreeSet<String> {
        [&self.open, &self.upstream].iter().flat_map(|repo| self.must(repo, &["rev-list", "--all"]).split_whitespace().map(String::from).collect::<Vec<_>>()).collect()
    }

    fn replayed(&self, args: &[&str], unread_version: bool) -> Result<Replayed, String> {
        let pulling = ReplayedCommand { sub: "pull".into(), rest: args.iter().map(|word| word.to_string()).collect(), ..ReplayedCommand::default() };
        let location = locate(&self.git, &self.open, &pulling)?;
        let into = self.isolated.folder("holding").unwrap();
        let holding = reproduce(&self.git, &location, &into, &pulling, true)?;
        if unread_version {
            return replay_with(&self.git, &holding, &pulling, &[], &|_| None);
        }
        replay_with(&self.git, &holding, &pulling, &[], &|git| saw_git::governed::pull::version::running_version(git))
    }

    /// Pull with git in a twin of the checkout and with the replay in its copy, and assert both end alike.
    fn assert_pulls_as_git_does(&self, args: &[&str]) -> Replayed {
        let known = self.known();
        let twin = self.isolated.folder("twin").unwrap();
        fs::remove_dir_all(&twin).unwrap();
        copy_tree(&self.open, &twin);
        let pulled: Vec<&str> = std::iter::once("pull").chain(args.iter().copied()).collect();
        let done = self.run(&twin, &pulled);
        let result = self.replayed(args, false).unwrap_or_else(|refused| panic!("pull {args:?}: {refused}"));
        let git_said = String::from_utf8_lossy(&done.stderr).into_owned();
        assert_eq!(result.finished, done.succeeded(), "pull {args:?}: git said {git_said:?}, the replay {:?}", result.output);
        if !done.succeeded() {
            let last = git_said.trim().lines().last().unwrap_or_default().to_string();
            assert!(result.output.1.contains(&last), "pull {args:?}: {last:?} not in {:?}", result.output);
        }
        let into = self.isolated.folder("holding").unwrap();
        let expected = self.end(&twin, &twin.join(".git"), &known);
        let found = self.end(&into.join("work"), &into.join("repo.git"), &known);
        for (part, value) in &expected {
            assert_eq!(found.get(part), Some(value), "pull {args:?}: {part}");
        }
        result
    }

    /// Read how a pull left a repository, each part by name.
    fn end(&self, work: &Path, git_dir: &Path, known: &BTreeSet<String>) -> BTreeMap<String, String> {
        let mut end = BTreeMap::new();
        let read = |args: &[&str]| String::from_utf8_lossy(&self.run(work, args).stdout).trim().to_string();
        end.insert("branch".into(), read(&["symbolic-ref", "-q", "HEAD"]));
        end.insert("head".into(), self.described(work, &read(&["rev-parse", "-q", "--verify", "HEAD"]), known));
        for line in read(&["for-each-ref", "--format=%(refname) %(objectname)"]).lines() {
            let (name, id) = line.split_once(' ').unwrap();
            end.insert(format!("ref {name}"), self.described(work, id, known));
        }
        end.insert("index".into(), read(&["ls-files", "-s"]));
        for name in STATE_FILES {
            let held = fs::read(git_dir.join(name)).map(|data| String::from_utf8_lossy(&data).into_owned()).unwrap_or_default();
            end.insert(format!("state {name}"), if name == "ORIG_HEAD" { self.described(work, held.trim(), known) } else { held });
        }
        end.insert("rebasing".into(), ["rebase-merge", "rebase-apply"].iter().filter(|folder| git_dir.join(folder).exists()).copied().collect::<Vec<_>>().join(" "));
        end.insert("files".into(), files_of(work, work).join("\n"));
        end
    }

    /// Describe a commit the pull made by what it holds, any other object by its id.
    fn described(&self, repo: &Path, id: &str, known: &BTreeSet<String>) -> String {
        if id.is_empty() || known.contains(id) || self.must(repo, &["cat-file", "-t", id]) != "commit" {
            return id.to_string();
        }
        let raw = self.must(repo, &["cat-file", "commit", id]);
        let (headers, message) = raw.split_once("\n\n").unwrap_or((&raw, ""));
        let mut parts = Vec::new();
        for header in headers.lines() {
            let (key, value) = header.split_once(' ').unwrap_or((header, ""));
            parts.push(match key {
                "parent" => format!("parent {}", self.described(repo, value, known)),
                "author" | "committer" => format!("{key} {}", value.rsplitn(3, ' ').nth(2).unwrap_or_default()),
                _ => header.to_string(),
            });
        }
        format!("commit[{}] {message}", parts.join("; "))
    }
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let (source, target) = (entry.path(), to.join(entry.file_name()));
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            copy_tree(&source, &target);
        } else if kind.is_symlink() {
            #[cfg(unix)]
            std::os::unix::fs::symlink(fs::read_link(&source).unwrap(), &target).unwrap();
        } else {
            fs::copy(&source, &target).unwrap();
        }
    }
}

fn files_of(top: &Path, folder: &Path) -> Vec<String> {
    let mut listed = Vec::new();
    let mut entries: Vec<_> = fs::read_dir(folder).unwrap().map(|entry| entry.unwrap().path()).collect();
    entries.sort();
    for path in entries {
        let relative = path.strip_prefix(top).unwrap().to_string_lossy().into_owned();
        if relative == ".git" {
            continue;
        }
        if path.is_dir() && !path.is_symlink() {
            listed.extend(files_of(top, &path));
        } else {
            listed.push(format!("{relative}: {:?}", fs::read(&path).unwrap_or_default()));
        }
    }
    listed
}

#[test]
fn a_pull_that_fast_forwards_or_has_nothing_new() {
    let twins = TwinPulls::new("governed-pull-ff");
    twins.write_commit(&twins.upstream, "new.txt", "new\n");
    let result = twins.assert_pulls_as_git_does(&[]);
    assert!(result.finished && result.fetch_head.is_some());
    twins.write_commit(&twins.open, "local.txt", "local\n");
    twins.assert_pulls_as_git_does(&[]);
}

#[test]
fn a_diverged_pull_merges_rebases_or_asks_how_to_reconcile() {
    let twins = TwinPulls::new("governed-pull-diverged");
    twins.write_commit(&twins.upstream, "new.txt", "new\n");
    twins.write_commit(&twins.open, "local.txt", "local\n");
    assert!(!twins.assert_pulls_as_git_does(&[]).finished);
    assert!(twins.assert_pulls_as_git_does(&["--no-rebase"]).finished);
    assert!(twins.assert_pulls_as_git_does(&["--rebase"]).finished);
    assert!(!twins.assert_pulls_as_git_does(&["--ff-only"]).finished);
    twins.must(&twins.open, &["config", "pull.rebase", "true"]);
    assert!(twins.assert_pulls_as_git_does(&[]).finished);
    twins.must(&twins.open, &["config", "pull.rebase", "sometimes"]);
    assert!(!twins.assert_pulls_as_git_does(&[]).finished);
}

#[test]
fn a_pull_names_the_exported_author_and_committer_like_git_does() {
    let mut twins = TwinPulls::new("governed-pull-exported-author");
    twins.write_commit(&twins.upstream, "new.txt", "new\n");
    twins.write_commit(&twins.open, "local.txt", "local\n");
    let exported = [("GIT_AUTHOR_NAME", "Exported"), ("GIT_AUTHOR_EMAIL", "exported@example.invalid"), ("GIT_COMMITTER_NAME", "Committer"), ("GIT_COMMITTER_EMAIL", "committer@example.invalid")];
    twins.git.inherited.extend(exported.map(|(name, value)| (name.into(), value.into())));
    for how in ["--no-rebase", "--rebase"] {
        assert!(twins.assert_pulls_as_git_does(&[how]).finished);
        let made = twins.must(&twins.isolated.folder("holding").unwrap().join("work"), &["log", "-1", "--format=%an, %cn"]);
        assert_eq!(made, if how == "--rebase" { "Operator, Committer" } else { "Exported, Committer" });
    }
}

#[test]
fn a_pull_that_names_its_remote_and_branch_and_one_that_conflicts() {
    let twins = TwinPulls::new("governed-pull-named");
    twins.write_commit(&twins.upstream, "kept.txt", "one\nTWO upstream\nthree\n");
    twins.write_commit(&twins.open, "kept.txt", "one\ntwo local\nthree\n");
    let result = twins.assert_pulls_as_git_does(&["--no-rebase", "origin", "main"]);
    assert!(!result.finished && result.state_left.iter().any(|name| name == "MERGE_HEAD"), "{:?}", result.state_left);
    twins.assert_pulls_as_git_does(&["--rebase", "origin", "main"]);
}

#[test]
fn a_rebasing_pull_over_uncommitted_work_and_a_dry_run() {
    let twins = TwinPulls::new("governed-pull-dirty");
    twins.write_commit(&twins.upstream, "new.txt", "new\n");
    twins.write_commit(&twins.open, "local.txt", "local\n");
    fs::write(twins.open.join("kept.txt"), "edited\n").unwrap();
    assert!(!twins.assert_pulls_as_git_does(&["--rebase"]).finished);
    assert!(twins.assert_pulls_as_git_does(&["--dry-run"]).finished);
}

#[test]
fn a_pull_whose_git_version_cannot_be_read_is_refused() {
    let twins = TwinPulls::new("governed-pull-version");
    let refused = twins.replayed(&[], true).unwrap_err();
    assert_eq!(refused, UNKNOWN_GIT_VERSION);
}

#[test]
fn a_pull_that_runs_a_program_or_names_a_strategy_git_does_not_build_in_is_refused() {
    let twins = TwinPulls::new("governed-pull-refused");
    for args in [&["--upload-pack=x"][..], &["--no-rebase", "-s", "mine"], &["--edit"], &["--rebase=interactive"], &["--recurse-submodules"], &["--set-upstream"]] {
        let refused = twins.replayed(args, false).unwrap_err();
        assert!(refused.ends_with("cannot be checked"), "{args:?}: {refused}");
    }
}

#[test]
fn a_refspec_names_the_remote_tracking_branch_git_pull_forks_from() {
    assert_eq!(tracking_branch("origin", "main"), "refs/remotes/origin/main");
    assert_eq!(tracking_branch("origin", "+refs/heads/topic:refs/x"), "refs/remotes/origin/topic");
    assert_eq!(tracking_branch(".", "heads/side"), "refs/heads/side");
    assert_eq!(tracking_branch("origin", ""), "refs/remotes/origin/HEAD");
    assert_eq!(tracking_branch("origin", "refs/tags/v1"), "");
}
