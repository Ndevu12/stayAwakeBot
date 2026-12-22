//! Tests removing the copies an older fix kept through the public interface, each in a sandbox of its own.

use std::fs;
use std::path::Path;

use saw_act::remediation::kept_copies::{remove_fixed, remove_rollback_store};
use saw_engine::judge::KeptCopy;
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

fn copy(path: &str, fix_committed: bool) -> KeptCopy {
    KeptCopy { path: SurrogateText::from(path), fix_committed }
}

#[test]
fn a_copy_whose_fix_is_committed_is_removed_with_its_empty_folders() {
    let isolated = Isolated::new("kept-copies-removed").unwrap();
    let repo = isolated.folder("repo").unwrap();
    fs::create_dir_all(repo.join(".saw/rollback/src")).unwrap();
    fs::write(repo.join(".saw/rollback/src/a.js"), "kept\n").unwrap();
    let proven = |_: &Path| Some(vec![copy(".saw/rollback/src/a.js", true)]);
    let (removed, left) = remove_fixed(&repo, &proven);
    assert_eq!((removed, left), (vec![".saw/rollback/src/a.js".to_string()], Vec::<String>::new()));
    assert!(!repo.join(".saw").exists());
}

#[test]
fn a_copy_whose_fix_is_not_committed_or_unproven_stays() {
    let isolated = Isolated::new("kept-copies-stay").unwrap();
    let repo = isolated.folder("repo").unwrap();
    fs::create_dir_all(repo.join(".saw/rollback")).unwrap();
    fs::write(repo.join(".saw/rollback/b.js"), "kept\n").unwrap();
    let pending = |_: &Path| Some(vec![copy(".saw/rollback/b.js", false)]);
    assert_eq!(remove_fixed(&repo, &pending), (Vec::new(), Vec::new()));
    let unknown = |_: &Path| None;
    assert_eq!(remove_fixed(&repo, &unknown), (Vec::new(), Vec::new()));
    assert!(repo.join(".saw/rollback/b.js").exists());
}

#[test]
#[cfg(unix)]
fn a_rollback_store_is_removed_and_one_behind_a_link_is_left() {
    let isolated = Isolated::new("kept-copies-store").unwrap();
    let (repo, outside) = (isolated.folder("repo").unwrap(), isolated.folder("outside").unwrap());
    for folder in [repo.join(".saw/rollback"), outside.join("rollback")] {
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("a.js"), "kept\n").unwrap();
    }
    remove_rollback_store(&repo);
    assert!(repo.join(".saw").exists() && !repo.join(".saw/rollback").exists());
    fs::remove_dir(repo.join(".saw")).unwrap();
    std::os::unix::fs::symlink(&outside, repo.join(".saw")).unwrap();
    remove_rollback_store(&repo);
    assert!(outside.join("rollback/a.js").exists());
}
