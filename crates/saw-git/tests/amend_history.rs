//! Tests the git core of amending history: a commit rebuilt keeping its author and message, what it
//! refuses to rebuild, a branch moved with its checkout, and the settings a signing call takes.

use std::fs;
use std::path::Path;
use std::time::Duration;

use saw_git::calls::{CAT_FILE_COMMIT, COMMIT_TREE_UNSIGNED, HASH_OBJECT_COMMIT, REV_PARSE_REVISION};
use saw_git::write::amend::{KeptWork, point_branch_at, rewrite_commit};
use saw_git::working_tree::saved_branch::{commit_tree, committer_identity};
use saw_git::write::commit_signing::RewriteSigning;
use saw_git::{Folders, Git, GitError, Request};
use saw_platform::programs::{self, Invocation};
use saw_platform::sandbox::Isolated;

fn sandboxed_git(isolated: &Isolated) -> Git {
    let mut env = isolated.sandbox().env().os_variables().clone();
    env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    Git::new(Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() }, env)
}

fn must(git: &Git, folder: &Path, args: &[&str]) -> String {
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
    String::from_utf8_lossy(&done.stdout).trim().to_string()
}

/// Make a repository with two commits on `main`, giving it and the two ids.
fn two_commits(isolated: &Isolated, git: &Git) -> (std::path::PathBuf, String, String) {
    let repo = isolated.folder("repo").unwrap();
    must(git, &repo, &["init", "-q", "-b", "main"]);
    must(git, &repo, &["config", "user.name", "Ada"]);
    must(git, &repo, &["config", "user.email", "ada@example.test"]);
    fs::write(repo.join("a.txt"), "one\n").unwrap();
    must(git, &repo, &["add", "a.txt"]);
    must(git, &repo, &["commit", "-qm", "first"]);
    let first = must(git, &repo, &["rev-parse", "HEAD"]);
    fs::write(repo.join("a.txt"), "two\n").unwrap();
    must(git, &repo, &["commit", "-qam", "second\n\nwith a body"]);
    (repo.clone(), first, must(git, &repo, &["rev-parse", "HEAD"]))
}

fn raw_commit(git: &Git, repo: &Path, commit: &str) -> String {
    String::from_utf8_lossy(&git.run(&Request::new(Some(repo), CAT_FILE_COMMIT.with(&[commit]))).unwrap().stdout).into_owned()
}

#[test]
fn a_rebuilt_commit_keeps_its_author_and_message_under_the_operator_as_committer() {
    let isolated = Isolated::new("amend-rebuilt-commit").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, first, second) = two_commits(&isolated, &git);
    let tree = must(&git, &repo, &["rev-parse", &format!("{first}^{{tree}}")]);
    let rebuilt = rewrite_commit(&git, isolated.sandbox().scratch(), &repo, &second, &tree, std::slice::from_ref(&first), &RewriteSigning::default(), Some(("Operator", "op@example.test"))).unwrap().commit;
    let raw = raw_commit(&git, &repo, &rebuilt);
    assert!(raw.starts_with(&format!("tree {tree}\nparent {first}\nauthor Ada <ada@example.test> ")), "{raw}");
    assert!(raw.contains("\ncommitter Operator <op@example.test> "), "{raw}");
    assert!(raw.ends_with("\n\nsecond\n\nwith a body\n"), "{raw}");
}

/// Store a commit of a tree under an author line, byte for byte.
fn commit_by(git: &Git, repo: &Path, tree: &str, author: &[u8]) -> String {
    let mut storing = Request::new(Some(repo), HASH_OBJECT_COMMIT.call());
    storing.stdin = Some([b"tree ", tree.as_bytes(), b"\nauthor ", author, b"\ncommitter Ada <ada@example.test> 1700000000 +0100\n\nmessage\n"].concat());
    let done = git.run(&storing).unwrap();
    assert!(done.succeeded(), "{}", String::from_utf8_lossy(&done.stderr));
    String::from_utf8_lossy(&done.stdout).trim().to_string()
}

fn author_line(git: &Git, repo: &Path, commit: &str) -> Vec<u8> {
    let raw = git.run(&Request::new(Some(repo), CAT_FILE_COMMIT.with(&[commit]))).unwrap().stdout;
    raw.split(|byte| *byte == b'\n').find_map(|line| line.strip_prefix(b"author ")).unwrap().to_vec()
}

const RECORDED_AUTHORS: [&[u8]; 15] = [
    b"Ada <ada@example.test> 1700000000 +0100",
    b"Jos\xe9 <jose@example.test> 1700000000 +0100",
    b"\"Ada, Acme Inc.\" <ada@example.test> 1700000000 +0100",
    b"Ada <'ada@example.test'> 1700000000 +0100",
    b"Ada <ada@example.test> 1700000000 -0000",
    b"Ada <ada@example.test> 1700000000 +0060",
    b" <ada@example.test> 1700000000 +0100",
    b"Ada <> 0 +0000",
    b"Ada <ada@example.test> 86400 -0330",
    b"Ada Smith Jr. <ada@example.test> 1700000000 +0100",
    b"A\xef\xb7\x90da <ada@example.test> 1700000000 +0100",
    b"Ada <a\xef\xbf\xbfb@example.test> 1700000000 +0100",
    b"Ada <ada@example.test> 9223372036854775807 +0100",
    b"Ada <ada@example.test> 1700000000 +9959",
    b"Ada <ada@example.test> 1700000000 -9999",
];

/// Author lines git refuses in an object it checks.
#[cfg(unix)]
const MALFORMED_AUTHORS: [&[u8]; 7] = [
    b"Ada <ada@example.test> 01700000000 +0000",
    b"Ada <ada@example.test> 1700000000 +051800",
    b"Ada <b@example.test> <ada@example.test> 1700000000 +0100",
    b"Ada <ada@example.test>> 1700000000 +0100",
    b"Ada <ada@example.test>",
    b"A>da <ada@example.test> 1700000000 +0100",
    b"A>da <ada@example.test> 1700000000 +9960",
];

/// Make an empty repository that refuses a malformed object.
#[cfg(unix)]
fn checking_host(isolated: &Isolated, git: &Git) -> std::path::PathBuf {
    let host = isolated.folder("host").unwrap();
    must(git, &host, &["init", "-q", "--bare"]);
    must(git, &host, &["config", "receive.fsckObjects", "true"]);
    host
}

#[cfg(unix)]
fn push_to(git: &Git, repo: &Path, host: &Path, commit: &str) {
    must(git, repo, &["push", "-q", "--force", &host.display().to_string(), &format!("{commit}:refs/heads/rebuilt")]);
}

#[test]
fn a_rebuilt_commit_names_its_author_byte_for_byte() {
    let isolated = Isolated::new("amend-recorded-authors").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, first, _) = two_commits(&isolated, &git);
    let tree = must(&git, &repo, &["rev-parse", &format!("{first}^{{tree}}")]);
    for author in RECORDED_AUTHORS {
        let commit = commit_by(&git, &repo, &tree, author);
        let rebuilt = rewrite_commit(&git, isolated.sandbox().scratch(), &repo, &commit, &tree, std::slice::from_ref(&first), &RewriteSigning::default(), Some(("Operator", "op@example.test"))).unwrap();
        assert_eq!((author_line(&git, &repo, &rebuilt.commit).escape_ascii().to_string(), rebuilt.keeps_its_author), (author.escape_ascii().to_string(), true));
        let raw = raw_commit(&git, &repo, &rebuilt.commit);
        assert!(raw.starts_with(&format!("tree {tree}\nparent {first}\nauthor ")) && raw.contains("\ncommitter Operator <op@example.test> ") && raw.ends_with("\n\nmessage\n"), "{raw}");
    }
}

#[test]
fn an_author_too_long_for_git_to_be_given_is_kept_too() {
    let isolated = Isolated::new("amend-long-author").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, first, _) = two_commits(&isolated, &git);
    let tree = must(&git, &repo, &["rev-parse", &format!("{first}^{{tree}}")]);
    let author = [&b"a".repeat(140_000)[..], b" <ada@example.test> 1700000000 +0100"].concat();
    let commit = commit_by(&git, &repo, &tree, &author);
    let rebuilt = rewrite_commit(&git, isolated.sandbox().scratch(), &repo, &commit, &tree, &[], &RewriteSigning::default(), Some(("Operator", "op@example.test"))).unwrap();
    assert!(rebuilt.keeps_its_author && author_line(&git, &repo, &rebuilt.commit) == author);
}

#[cfg(unix)]
#[test]
fn a_malformed_author_is_written_as_git_writes_it_also_with_a_git_that_stores_any_line() {
    use std::os::unix::fs::PermissionsExt;

    let isolated = Isolated::new("amend-malformed-authors").unwrap();
    let mut git = sandboxed_git(&isolated);
    let (repo, first, _) = two_commits(&isolated, &git);
    let tree = must(&git, &repo, &["rev-parse", &format!("{first}^{{tree}}")]);
    let host = checking_host(&isolated, &git);
    let real = saw_git::real_git(&git.inherited).unwrap();
    let older = format!("#!/bin/sh\nfor word; do [ \"$word\" = hash-object ] && unchecked=--literally; done\nexec '{}' \"$@\" $unchecked\n", real.display());
    let older = isolated.file("older/git", older.as_bytes()).unwrap();
    fs::set_permissions(&older, fs::Permissions::from_mode(0o755)).unwrap();
    git.program = Some(older);
    for author in MALFORMED_AUTHORS {
        let commit = commit_by(&git, &repo, &tree, author);
        assert_eq!(author_line(&git, &repo, &commit), author);
        let rebuilt = rewrite_commit(&git, isolated.sandbox().scratch(), &repo, &commit, &tree, &[], &RewriteSigning::default(), Some(("Operator", "op@example.test"))).unwrap();
        let written = author_line(&git, &repo, &rebuilt.commit);
        assert!(!rebuilt.keeps_its_author && written != author && !written.starts_with(b"saw "), "{}", written.escape_ascii());
        push_to(&git, &repo, &host, &rebuilt.commit);
    }
}

#[cfg(unix)]
#[test]
fn a_signed_commit_says_when_its_author_is_written_another_way() {
    use std::os::unix::fs::PermissionsExt;

    let isolated = Isolated::new("amend-signed-authors").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, first, _) = two_commits(&isolated, &git);
    let tree = must(&git, &repo, &["rev-parse", &format!("{first}^{{tree}}")]);
    let signer = isolated.file("signer", b"#!/bin/sh\ncat >/dev/null\nprintf '\\n[GNUPG:] SIG_CREATED D 22 8 00 1700000000 X\\n' >&2\nprintf '%s\\n' 'a signature'\n").unwrap();
    fs::set_permissions(&signer, fs::Permissions::from_mode(0o755)).unwrap();
    let signing = RewriteSigning { signs: true, settings: vec![("gpg.program".into(), signer.display().to_string())] };
    let host = checking_host(&isolated, &git);
    for author in RECORDED_AUTHORS.iter().filter(|author| !author.starts_with(b" ")) {
        let commit = commit_by(&git, &repo, &tree, author);
        let rebuilt = rewrite_commit(&git, isolated.sandbox().scratch(), &repo, &commit, &tree, &[], &signing, Some(("Operator", "op@example.test"))).unwrap();
        assert!(raw_commit(&git, &repo, &rebuilt.commit).contains("\ngpgsig a signature\n"));
        let expected = !author.contains(&b'"') && !author.contains(&b'\'') && !author.ends_with(b"-0000") && !author.ends_with(b"+0060") && !author.ends_with(b"-9999") && std::str::from_utf8(author).is_ok_and(|line| !line.contains(['\u{fdd0}', '\u{ffff}']));
        assert_eq!((rebuilt.keeps_its_author, author_line(&git, &repo, &rebuilt.commit) == *author), (expected, expected), "{}", author.escape_ascii());
        push_to(&git, &repo, &host, &rebuilt.commit);
    }
}

#[test]
fn a_configured_name_that_is_not_utf_8_is_recorded_as_git_records_it() {
    let isolated = Isolated::new("amend-latin1-name").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, first, _) = two_commits(&isolated, &git);
    let settings = repo.join(".git/config");
    fs::write(&settings, [&fs::read(&settings).unwrap()[..], b"[user]\n\tname = Jos\xe9 Mu\xc3\xb1oz\xa0\n"].concat()).unwrap();
    let (name, email) = committer_identity(&git, &repo).unwrap();
    assert_eq!((name.as_str(), email.as_str()), ("José Muñoz\u{a0}", "ada@example.test"));
    must(&git, &repo, &["commit", "-q", "--allow-empty", "-m", "by git"]);
    let tree = must(&git, &repo, &["rev-parse", &format!("{first}^{{tree}}")]);
    let saved = commit_tree(&git, &repo, &tree, &first, "saved", (&name, &email)).unwrap();
    let rebuilt = rewrite_commit(&git, isolated.sandbox().scratch(), &repo, &first, &tree, &[], &RewriteSigning::default(), None).unwrap().commit;
    let named = |commit: &str| must(&git, &repo, &["log", "-1", "--format=%cn", commit]);
    assert_eq!([named(&saved), named(&rebuilt)], [named("HEAD"), named("HEAD")]);
}

#[test]
fn a_commit_recording_an_encoding_is_not_rebuilt() {
    let isolated = Isolated::new("amend-encoding-refused").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, first, _) = two_commits(&isolated, &git);
    must(&git, &repo, &["-c", "i18n.commitEncoding=ISO-8859-1", "commit", "-q", "--allow-empty", "-m", "encoded"]);
    let encoded = must(&git, &repo, &["rev-parse", "HEAD"]);
    let refused = rewrite_commit(&git, isolated.sandbox().scratch(), &repo, &encoded, &first, &[], &RewriteSigning::default(), None).unwrap_err();
    assert_eq!((refused.kind, refused.reason.as_str()), ("headers", "this commit records encoding, which a replacement cannot carry"));
}

#[test]
fn a_checked_out_branch_moves_with_its_files_and_refuses_while_they_hold_work() {
    let isolated = Isolated::new("amend-branch-moves").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, first, second) = two_commits(&isolated, &git);
    let scratch = isolated.sandbox().scratch();
    fs::write(repo.join("a.txt"), "mine\n").unwrap();
    assert_eq!(point_branch_at(&git, scratch, &repo, "main", &first, &second, KeptWork::default()), Ok(false));
    must(&git, &repo, &["checkout", "--", "a.txt"]);
    assert_eq!(point_branch_at(&git, scratch, &repo, "main", &first, &second, KeptWork::default()), Ok(true));
    assert_eq!(fs::read_to_string(repo.join("a.txt")).unwrap(), "one\n");
    assert_eq!(String::from_utf8_lossy(&git.run(&Request::new(Some(&repo), REV_PARSE_REVISION.with(&["main"]))).unwrap().stdout).trim(), first);
    assert_eq!(must(&git, &repo, &["status", "--porcelain"]), "");
}

#[test]
fn a_signing_call_takes_only_signing_settings_and_no_other_call_takes_any() {
    let isolated = Isolated::new("amend-signing-settings").unwrap();
    let git = sandboxed_git(&isolated);
    let (repo, first, _) = two_commits(&isolated, &git);
    let message = isolated.file("message", b"m\n").unwrap();
    let mut request = Request::new(Some(&repo), COMMIT_TREE_UNSIGNED.with(&[message.to_str().unwrap(), &first]));
    request.commit_signing = vec!["-c".into(), "core.hooksPath=/elsewhere".into()];
    assert!(matches!(git.run(&request), Err(GitError::Refused(why)) if why.ends_with("a setting given to sign the commit is not a signing setting")));
    let mut request = Request::new(Some(&repo), CAT_FILE_COMMIT.with(&[&first]));
    request.commit_signing = vec!["-c".into(), "commit.gpgsign=false".into()];
    assert!(matches!(git.run(&request), Err(GitError::Refused(why)) if why.ends_with("the call signs no commit")));
}
