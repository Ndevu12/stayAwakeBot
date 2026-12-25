//! Tests that every file a commit records is written into a folder exactly as stored, whatever the
//! working tree and the line-ending settings hold, and that a missing commit is reported.

use std::fs;
use std::path::PathBuf;

use saw_git::working_tree::stored_files::write_stored_files;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

mod support;

const STORED_NOTES: &[u8] = b"one\ntwo\n";

struct Places {
    isolated: Isolated,
    git: Git,
    repo: PathBuf,
}

impl Places {
    fn new(name: &str) -> Places {
        let isolated = Isolated::new(name).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
        let repo = isolated.folder("repo").unwrap();
        Places { isolated, git, repo }
    }

    fn fixture(&self, args: &[&str]) -> String {
        support::fixture_git(&self.git.inherited, &self.repo, args, &[])
    }

    fn committed_with_crlf_settings(&self) -> String {
        self.fixture(&["init", "-q"]);
        fs::write(self.repo.join("notes.txt"), STORED_NOTES).unwrap();
        fs::write(self.repo.join(".gitattributes"), b"* text eol=crlf\n").unwrap();
        fs::create_dir_all(self.repo.join("tools")).unwrap();
        fs::write(self.repo.join("tools").join("run"), b"echo ran\n").unwrap();
        self.fixture(&["add", "-A"]);
        self.fixture(&["update-index", "--chmod=+x", "tools/run"]);
        self.fixture(&["commit", "-q", "-m", "one"]);
        self.fixture(&["config", "core.autocrlf", "true"]);
        fs::write(self.repo.join("notes.txt"), b"changed in the working tree\n").unwrap();
        self.fixture(&["rev-parse", "HEAD"])
    }

    fn destination(&self) -> PathBuf {
        self.isolated.folder("written").unwrap()
    }
}

#[test]
fn every_file_is_written_as_stored_not_as_the_working_tree_or_the_settings_would_have_it() {
    let places = Places::new("stored-files-as-stored");
    let commit = places.committed_with_crlf_settings();
    let destination = places.destination();
    assert!(write_stored_files(&places.git, places.isolated.sandbox().scratch(), &places.repo, &commit, &destination));
    assert_eq!(fs::read(destination.join("notes.txt")).unwrap(), STORED_NOTES);
    assert_eq!(fs::read(destination.join(".gitattributes")).unwrap(), b"* text eol=crlf\n");
    assert_eq!(fs::read(destination.join("tools").join("run")).unwrap(), b"echo ran\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_ne!(fs::metadata(destination.join("tools").join("run")).unwrap().permissions().mode() & 0o111, 0);
    }
}

#[test]
fn a_commit_the_repository_does_not_hold_is_not_written_out() {
    let places = Places::new("stored-files-missing");
    let head = places.committed_with_crlf_settings();
    let missing = "1".repeat(head.len());
    let destination = places.destination();
    assert!(!write_stored_files(&places.git, places.isolated.sandbox().scratch(), &places.repo, &missing, &destination));
}
