//! Tests the settings a commit saw makes for a repository signs with: its own signing settings, and
//! only the operator's own signer programs.

use std::fs;
use std::path::Path;
use std::time::Duration;

use saw_git::governed::signing::commit_signing;
use saw_git::{Folders, Git};
use saw_platform::programs::{self, Invocation};
use saw_platform::sandbox::Isolated;

fn sandboxed_git(isolated: &Isolated) -> Git {
    let mut env = isolated.sandbox().env().os_variables().clone();
    env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    Git::new(Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() }, env)
}

fn must(git: &Git, folder: &Path, args: &[&str]) {
    let invocation = Invocation {
        program: saw_git::real_git(&git.inherited).expect("git is on PATH"),
        args: args.iter().map(|arg| arg.to_string()).collect(),
        env: git.inherited.clone(),
        cwd: Some(folder.to_path_buf()),
        timeout: Duration::from_secs(60),
        ..Invocation::default()
    };
    let done = programs::run(&invocation).expect("git ran");
    assert!(done.succeeded(), "git {args:?}: {}", String::from_utf8_lossy(&done.stderr));
}

fn settings(given: &[String]) -> Vec<&str> {
    given.chunks(2).map(|pair| {
        assert_eq!(pair[0], "-c");
        pair[1].as_str()
    }).collect()
}

#[test]
fn a_repository_that_signs_gives_its_key_and_the_operator_s_own_signer() {
    let isolated = Isolated::new("governed-signing").unwrap();
    let git = sandboxed_git(&isolated);
    let repo = isolated.folder("repo").unwrap();
    must(&git, &repo, &["init", "-q"]);
    fs::write(repo.join("signing-key"), "key").unwrap();
    for (key, value) in [("commit.gpgsign", "yes"), ("gpg.format", "ssh"), ("user.signingkey", "signing-key"), ("gpg.ssh.program", "./repo-signer"), ("user.name", "Operator")] {
        must(&git, &repo, &["config", key, value]);
    }
    fs::write(isolated.root().join("home/.gitconfig"), "[gpg \"ssh\"]\n\tprogram = /usr/bin/operator-signer\n[gpg]\n\tprogram = operator-gpg\n").unwrap();
    let whole_key = format!("user.signingkey={}", fs::canonicalize(repo.join("signing-key")).unwrap().to_string_lossy());
    assert_eq!(settings(&commit_signing(&git, &repo)), [
        "commit.gpgsign=true", "gpg.format=ssh", "gpg.openpgp.program=operator-gpg", "gpg.program=operator-gpg", "gpg.ssh.defaultkeycommand=",
        "gpg.ssh.program=/usr/bin/operator-signer", "gpg.x509.program=gpgsm", whole_key.as_str(),
    ]);
}

#[test]
fn a_repository_that_does_not_sign_says_so_with_git_s_own_signers() {
    let isolated = Isolated::new("governed-not-signing").unwrap();
    let git = sandboxed_git(&isolated);
    let repo = isolated.folder("repo").unwrap();
    must(&git, &repo, &["init", "-q"]);
    assert_eq!(settings(&commit_signing(&git, &repo)), [
        "commit.gpgsign=false", "gpg.openpgp.program=gpg", "gpg.program=gpg", "gpg.ssh.defaultkeycommand=", "gpg.ssh.program=ssh-keygen",
        "gpg.x509.program=gpgsm",
    ]);
}

#[test]
fn the_operator_s_global_setting_signs_when_the_repository_names_none() {
    let isolated = Isolated::new("governed-global-signing").unwrap();
    let git = sandboxed_git(&isolated);
    let repo = isolated.folder("repo").unwrap();
    must(&git, &repo, &["init", "-q"]);
    fs::write(isolated.root().join("home/.gitconfig"), "[commit]\n\tgpgsign = on\n[user]\n\tsigningkey = /keys/operator\n").unwrap();
    let given = commit_signing(&git, &repo);
    assert_eq!(settings(&given)[0], "commit.gpgsign=true");
    assert!(settings(&given).contains(&"user.signingkey=/keys/operator"), "{given:?}");
}
