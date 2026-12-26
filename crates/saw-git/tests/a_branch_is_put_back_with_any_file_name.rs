#![cfg(all(unix, not(target_os = "macos")))]
//! An unchanged file is no change, and a moved branch is put back to where it was, whatever bytes the names of its files hold.

mod support;

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use saw_git::write::amend::branch_moves::{KeptWork, is_dirty, point_branch_at};
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::scratch::Scratch;

#[test]
fn a_moved_branch_goes_back_and_an_unchanged_file_written_anew_is_no_change() {
    for (at, name) in [b"plain.txt".as_slice(), b"caf\xe9.txt"].into_iter().enumerate() {
        let isolated = Isolated::new(&format!("put-back-any-name-{at}")).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
        let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
        let repo = isolated.folder("repo").unwrap();
        let run = |args: &[&str]| support::fixture_git(&git.inherited, &repo, args, &[]).trim().to_string();
        let file = repo.join(Path::new(OsStr::from_bytes(name)));
        run(&["init", "-q", "-b", "main"]);
        let commit = |text: &str| {
            fs::write(&file, text).unwrap();
            run(&["add", "-A"]);
            run(&["commit", "-q", "-m", "one"]);
            run(&["rev-parse", "HEAD"])
        };
        let (old, new) = (commit("one\n"), commit("two\n"));
        run(&["reset", "-q", "--hard", &old]);
        let scratch = Scratch::new(isolated.folder("scratch").unwrap(), isolated.folder("reports").unwrap());
        for (to, from, text) in [(&new, &old, "two\n"), (&old, &new, "one\n"), (&new, &old, "two\n")] {
            assert_eq!(point_branch_at(&git, &scratch, &repo, "main", to, from, KeptWork::default()), Ok(true), "{at}: {text}");
            assert_eq!(fs::read_to_string(&file).unwrap(), text);
            fs::write(&file, text).unwrap();
            assert!(!is_dirty(&git, &scratch, &repo), "{at}: {text}");
        }
        fs::write(&file, "six\n").unwrap();
        assert!(is_dirty(&git, &scratch, &repo));
        run(&["checkout", "-q", "."]);
        assert_eq!(run(&["status", "--porcelain"]), "");
    }
}
