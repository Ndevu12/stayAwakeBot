//! Tests that a commit names the file at a path, and none for a path below a submodule.

use saw_git::history::GitHistory;
use saw_git::history::reads::HistoryReads;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;

mod support;

const BLOB: &str = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";

#[test]
fn a_file_whose_folder_became_a_submodule_is_gone() {
    let isolated = Isolated::new("file-by-its-path").unwrap();
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let file = isolated.file("repo/lib/index.js", b"").unwrap();
    let repo = file.ancestors().nth(2).unwrap();
    let run = |args: &[&str]| support::fixture_git(&git.inherited, repo, args, &[]).trim().to_string();
    run(&["init", "-q"]);
    run(&["add", "-A"]);
    run(&["commit", "-q", "-m", "a folder"]);
    let as_folder = run(&["rev-parse", "HEAD"]);
    run(&["rm", "-q", "--cached", "-r", "lib"]);
    run(&["update-index", "--add", "--cacheinfo", &format!("160000,{as_folder},lib")]);
    run(&["commit", "-q", "-m", "a submodule"]);
    let as_submodule = run(&["rev-parse", "HEAD"]);
    let scratch = Scratch::new(isolated.folder("tmp").unwrap(), isolated.folder("kept").unwrap());
    let history = GitHistory::new(repo, &git, None, &scratch);
    let path = SurrogateText::from("lib/index.js");
    assert_eq!(history.blob_id_at(&as_folder, &path).as_deref(), Some(BLOB));
    assert_eq!(history.blob_id_at(&as_submodule, &path), None);
}
