//! Tests that the commits a replayed command makes name the author and committer its environment
//! gives, with no name in any settings.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_git::command_typing::Environment;
use saw_git::command_typing::typed_command::{read, take_environment};
use saw_git::governed::pull::version::running_version;
use saw_git::governed::reproduce::reproduce;
use saw_git::governed::{ReplayedCommand, locate, replay_with};
use saw_git::{Folders, Git};
use saw_platform::programs::{self, Invocation};
use saw_platform::sandbox::{Isolated, plant_program};

const FAKE_SSH: &str = "#!/bin/sh\nfor last; do :; done\nexec sh -c \"git ${last#git-}\"\n";
const GIVEN: [(&str, &str); 4] =
    [("GIT_AUTHOR_NAME", "Ada"), ("GIT_AUTHOR_EMAIL", "ada@example.invalid"), ("GIT_COMMITTER_NAME", "Grace"), ("GIT_COMMITTER_EMAIL", "grace@example.invalid")];
const NAMED: &str = "Ada <ada@example.invalid> / Grace <grace@example.invalid>";
const SOMEONE: [&str; 4] = ["-c", "user.name=Someone", "-c", "user.email=someone@example.invalid"];

/// A checkout with no name in its settings, cloned from an upstream it fetches over a local
/// stand-in for ssh.
struct Places {
    isolated: Isolated,
    git: Git,
    upstream: PathBuf,
    open: PathBuf,
}

impl Places {
    fn new(name: &str) -> Places {
        let isolated = Isolated::new(name).unwrap();
        let ssh = isolated.folder("bin").unwrap().join("fake-ssh");
        plant_program(&ssh, FAKE_SSH, 0o755).unwrap();
        let mut env = isolated.sandbox().env().os_variables().clone();
        env.insert("GIT_SSH_COMMAND".into(), ssh.into_os_string());
        env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let (upstream, open) = (isolated.folder("upstream").unwrap(), isolated.folder("open").unwrap());
        let places = Places { git: Git::new(folders, env), isolated, upstream, open };
        places.must(&places.upstream, &["init", "-q", "-b", "main"]);
        places.commit(&places.upstream, "kept.txt");
        places.must(&places.open, &["clone", "-q", &places.upstream.to_string_lossy(), "."]);
        places.must(&places.open, &["remote", "set-url", "origin", &format!("ssh://localhost{}", places.upstream.to_string_lossy())]);
        places.must(&places.open, &["config", "commit.gpgsign", "false"]);
        places
    }

    fn must(&self, folder: &Path, args: &[&str]) -> String {
        let invocation = Invocation {
            program: saw_git::real_git(&self.git.inherited).expect("git is on PATH"),
            args: args.iter().map(|arg| arg.to_string()).collect(),
            env: self.git.inherited.clone(),
            cwd: Some(folder.to_path_buf()),
            timeout: Duration::from_secs(60),
            ..Invocation::default()
        };
        let done = programs::run(&invocation).expect("git ran");
        assert!(done.succeeded(), "git {args:?}: {}", String::from_utf8_lossy(&done.stderr));
        String::from_utf8_lossy(&done.stdout).trim().to_string()
    }

    /// Commit a new file in a repository, naming someone in the command's own settings.
    fn commit(&self, repo: &Path, name: &str) {
        fs::write(repo.join(name), format!("{name}\n")).unwrap();
        self.must(repo, &["add", name]);
        self.must(repo, &[&SOMEONE[..], &["commit", "-q", "-m", name]].concat());
    }

    /// Replay a command given the author and committer, and read who the commit it leaves on `main` names.
    fn named_by_replay(&self, sub: &str, rest: &[&str]) -> String {
        let mut command = ReplayedCommand { sub: sub.into(), rest: rest.iter().map(|word| word.to_string()).collect(), ..ReplayedCommand::default() };
        command.typed.identity = GIVEN.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect();
        let location = locate(&self.git, &self.open, &command).unwrap();
        let into = self.isolated.folder("holding").unwrap();
        let holding = reproduce(&self.git, &location, &into, &command, true).unwrap();
        let result = replay_with(&self.git, &holding, &command, &[], &|git| running_version(git)).unwrap();
        assert!(result.finished, "{sub} {rest:?}: {} {:?}", result.said, result.output);
        let main = result.refs.iter().find(|change| change.name == b"refs/heads/main").expect("main moved");
        self.must(&holding.work, &["log", "-1", "--format=%an <%ae> / %cn <%ce>", &main.new])
    }
}

#[test]
fn a_replayed_merge_names_the_author_and_committer_the_command_was_given() {
    let places = Places::new("governed-merge-names");
    places.must(&places.open, &["checkout", "-q", "-b", "topic"]);
    places.commit(&places.open, "topic.txt");
    places.must(&places.open, &["checkout", "-q", "main"]);
    places.commit(&places.open, "main.txt");
    assert_eq!(places.named_by_replay("merge", &["--no-edit", "topic"]), NAMED);
}

#[test]
fn a_replayed_pull_that_merges_names_the_author_and_committer_the_command_was_given() {
    let places = Places::new("governed-pull-names");
    places.commit(&places.upstream, "upstream.txt");
    places.commit(&places.open, "open.txt");
    assert_eq!(places.named_by_replay("pull", &["--no-rebase"]), NAMED);
}

#[test]
fn the_author_and_committer_stay_in_the_environment_and_reach_the_command() {
    let environment: Environment = GIVEN.iter().map(|(name, value)| (name.to_string(), value.to_string())).chain([("HOME".to_string(), "/h".to_string())]).collect();
    let (left, taken) = take_environment(&environment);
    assert!(GIVEN.iter().all(|(name, value)| left.get(*name).map(String::as_str) == Some(*value)), "{left:?}");
    let command = ReplayedCommand::of(read(&["merge".to_string(), "topic".to_string()], &taken).unwrap());
    let given: Vec<(&str, String)> = command.identity().into_iter().map(|(name, value)| (name, value.to_string_lossy().into_owned())).collect();
    assert_eq!(given, GIVEN.iter().map(|(name, value)| (*name, value.to_string())).collect::<Vec<_>>());
    assert!(!taken.contains_key("HOME"));
}
