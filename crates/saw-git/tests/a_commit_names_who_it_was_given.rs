//! Tests that a commit saw makes names the author and committer saw gave, whatever the environment names.

use std::ffi::OsString;
use std::path::PathBuf;

use saw_git::write::amend::rewrite_commit;
use saw_git::write::commit_signing::RewriteSigning;
use saw_git::working_tree::saved_branch::commit_tree;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

mod support;

const EVERY_FIELD: [&str; 4] = ["GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"];

/// A repository with one commit by Ada, and a git whose environment names these people.
struct Place {
    isolated: Isolated,
    repo: PathBuf,
    git: Git,
}

impl Place {
    /// Name the author and the committer in the environment, or nobody.
    fn new(name: &str, person: Option<(&str, &str)>) -> Place {
        let isolated = Isolated::new(name).unwrap();
        let mut environment = isolated.sandbox().env().os_variables().clone();
        environment.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
        let repo = isolated.folder("repo").unwrap();
        for args in [&["init", "-q", "-b", "main"][..], &["config", "user.name", "Local"], &["config", "user.email", "local@example.test"], &["config", "commit.gpgsign", "false"]] {
            support::fixture_git(&environment, &repo, args, &[]);
        }
        support::fixture_git(&environment, &repo, &["commit", "-q", "--allow-empty", "--author", "Ada <ada@example.test>", "-m", "first"], &[]);
        if let Some((name, email)) = person {
            environment.extend(EVERY_FIELD.iter().zip([name, email, name, email]).map(|(field, value)| (OsString::from(field), OsString::from(value))));
        }
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        Place { git: Git::new(folders, environment), repo, isolated }
    }

    fn read(&self, args: &[&str]) -> String {
        support::fixture_git(&self.git.inherited, &self.repo, args, &[])
    }

    fn people(&self, commit: &str) -> String {
        self.read(&["log", "-1", "--format=%an <%ae>, %cn <%ce>", commit])
    }
}

const PEOPLE: [Option<(&str, &str)>; 3] = [None, Some(("Ada", "ada@example.test")), Some(("Zed", "zed@example.test"))];

#[test]
fn a_rebuilt_commit_keeps_its_author() {
    for (count, person) in PEOPLE.into_iter().enumerate() {
        let place = Place::new(&format!("commit-names-rebuilt-{count}"), person);
        let (head, tree) = (place.read(&["rev-parse", "HEAD"]), place.read(&["rev-parse", "HEAD^{tree}"]));
        let rebuilt = rewrite_commit(&place.git, place.isolated.sandbox().scratch(), &place.repo, &head, &tree, &[], &RewriteSigning::default(), Some(("Ada", "ada@example.test"))).unwrap().commit;
        assert_eq!(place.people(&rebuilt), "Ada <ada@example.test>, Ada <ada@example.test>", "{person:?}");
    }
}

#[test]
fn uncommitted_work_is_saved_under_the_name_it_was_given() {
    for (count, person) in PEOPLE.into_iter().enumerate() {
        let place = Place::new(&format!("commit-names-saved-{count}"), person);
        let (head, tree) = (place.read(&["rev-parse", "HEAD"]), place.read(&["rev-parse", "HEAD^{tree}"]));
        let saved = commit_tree(&place.git, &place.repo, &tree, &head, "saved", ("Ada", "ada@example.test")).unwrap();
        assert_eq!(place.people(&saved), "Ada <ada@example.test>, Ada <ada@example.test>", "{person:?}");
    }
}

#[cfg(unix)]
#[test]
fn a_test_signature_is_made_whoever_the_environment_names() {
    use std::os::unix::fs::PermissionsExt;

    use saw_git::write::signing_decision::probe::first_probe_failure;

    for (count, person) in PEOPLE.into_iter().enumerate() {
        let place = Place::new(&format!("commit-names-signed-{count}"), person);
        let signer = place.isolated.file("signer", b"#!/bin/sh\ncat >/dev/null\nprintf '\\n[GNUPG:] SIG_CREATED D 22 8 00 1700000000 X\\n' >&2\nprintf '%s\\n' '-----BEGIN PGP SIGNATURE-----' '' 'aW5lcnQ=' '-----END PGP SIGNATURE-----'\n").unwrap();
        std::fs::set_permissions(&signer, std::fs::Permissions::from_mode(0o755)).unwrap();
        let settings = [("gpg.program".to_string(), signer.display().to_string())].into();
        assert_eq!(first_probe_failure(&place.git, place.isolated.sandbox().scratch(), &settings), None, "{person:?}");
    }
}
