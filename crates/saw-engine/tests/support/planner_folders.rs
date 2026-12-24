//! Folders the planner's tests plan over, and the git and options they plan with.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use saw_engine::policy::ScanOptions;
use saw_git::{Folders, Git};
use saw_platform::files::path_text;
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// Build the git a test's planner asks. Takes the test's sandbox. Returns the git.
pub fn git_for(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("git/hooks").unwrap(), neutral: isolated.folder("git/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

/// Build a scan's options. Takes the folder names a walk leaves out. Returns the options.
pub fn options(left_out: &[&str]) -> ScanOptions {
    ScanOptions {
        exclude_dirs: left_out.iter().map(|name| (*name).to_string()).collect::<BTreeSet<_>>(),
        exclude_dirs_named: false,
        keep_dirs: BTreeSet::new(),
        max_file_bytes: 2_000_000,
        remote_clone_depth: 50,
        scan_build_outputs: false,
        deep: false,
        history: false,
        branches: false,
        dependency_advisories: false,
        external_audit: false,
    }
}

/// Make a folder that holds an empty `.git` folder. Takes its path.
pub fn work_tree(folder: &Path) {
    fs::create_dir_all(folder.join(".git")).unwrap();
}

/// Make a git directory: a HEAD naming a branch, and objects and refs folders. Takes its path.
pub fn git_directory(folder: &Path) {
    fs::create_dir_all(folder.join("objects")).unwrap();
    fs::create_dir_all(folder.join("refs").join("heads")).unwrap();
    fs::write(folder.join("HEAD"), "ref: refs/heads/main\n").unwrap();
}

/// Write a file, making its folders. Takes its path. Returns the path.
pub fn file(path: &Path) -> &Path {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, "export const ok = 1;\n").unwrap();
    path
}

/// Give a path's text, for a pattern. Takes the path. Returns the text.
pub fn pattern(path: &Path) -> SurrogateText {
    path_text(path)
}
