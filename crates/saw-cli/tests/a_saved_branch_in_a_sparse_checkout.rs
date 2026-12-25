//! Tests what the branch of uncommitted work holds when a fix runs in a sparse checkout.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::kept::Home;
use support::run_in;

const SAW: &str = env!("CARGO_BIN_EXE_saw");
const EDITED: &str = "lib/work.txt";
const NOTE: &str = "lib/public/fonts/README.md";
const CONE: &[&str] = &["--cone", "lib"];
const SPARSE_INDEX: &[&str] = &["--cone", "--sparse-index", "lib"];
const PATTERNS: &[&str] = &["--no-cone", "/lib/"];

/// The note the malware leaves beside its fonts, joined at run time from pieces no scan names.
fn font_note() -> String {
    ["# Fonts Directory\nThis directory contains custom fonts for the ", "Block", "chain Explorer application.\nRequired: ", "Block", "chainFont-Regular, TechMono-Regular.\n"].concat()
}

/// A repository with a note to fix in `lib`, whose checkout leaves every other folder out.
struct Sparse {
    home: Home,
    repo: PathBuf,
}

impl Sparse {
    fn new(label: &str) -> Sparse {
        let home = Home::new(Isolated::new(label).unwrap());
        let repo = home.repository("project");
        let sparse = Sparse { home, repo };
        for (path, content) in [(EDITED, "before\n"), ("lib/gone.txt", "gone\n"), (NOTE, &font_note()), ("docs/a.txt", "a\n"), ("docs/deep/b.txt", "b\n"), ("other/c.txt", "c\n")] {
            sparse.write(path, content);
        }
        sparse.git(&["add", "-A"]);
        sparse.git(&["commit", "-q", "-m", "files"]);
        sparse
    }

    fn git(&self, args: &[&str]) {
        self.home.real(&self.repo, args);
    }

    fn write(&self, path: &str, content: &str) {
        fs::create_dir_all(self.repo.join(path).parent().unwrap()).unwrap();
        fs::write(self.repo.join(path), content).unwrap();
    }

    fn leave_out(&self, form: &[&str]) {
        self.git(&[&["sparse-checkout", "set"], form].concat());
        assert!(!self.repo.join("docs").exists(), "{form:?}");
    }

    fn read(&self, args: &[&str]) -> String {
        let done = run_in(&self.home.git, args, &self.repo, &self.home.variables());
        assert!(done.success(), "{args:?}: {}", done.said());
        String::from_utf8_lossy(&done.stdout).into_owned()
    }

    /// Run the fix and give all it said.
    fn fixed(&self) -> String {
        let done = run_in(Path::new(SAW), &["fix", "."], &self.repo, &self.home.variables());
        String::from_utf8_lossy(&done.stdout).into_owned() + &done.said()
    }

    /// Run the fix and give each change the branch of uncommitted work makes to HEAD.
    fn saved(&self) -> Vec<String> {
        let said = self.fixed();
        let branches = self.read(&["for-each-ref", "--format=%(refname:short)", "refs/heads/saw/"]);
        let branch = branches.lines().next().unwrap_or_else(|| panic!("nothing was saved: {said}"));
        self.read(&["diff", "--name-status", "--no-renames", "HEAD", branch]).lines().map(|line| line.replace('\t', " ")).collect()
    }

    fn text_saved_at(&self, path: &str) -> String {
        let branch = self.read(&["for-each-ref", "--format=%(refname:short)", "refs/heads/saw/"]);
        self.read(&["show", &format!("{}:{path}", branch.trim())])
    }
}

#[test]
fn files_left_out_of_the_checkout_stay_on_the_saved_branch() {
    for (at, form) in [CONE, SPARSE_INDEX, PATTERNS].into_iter().enumerate() {
        let sparse = Sparse::new(&format!("sparse-saved-{at}"));
        sparse.leave_out(form);
        sparse.write(EDITED, "after\n");
        sparse.write("lib/new.txt", "new\n");
        fs::remove_file(sparse.repo.join("lib/gone.txt")).unwrap();
        assert_eq!(sparse.saved(), ["D lib/gone.txt", "A lib/new.txt", &format!("D {NOTE}"), &format!("M {EDITED}")], "{form:?}");
    }
}

/// A merge under way that changed files in the folders left out.
fn merging(label: &str) -> Sparse {
    let sparse = Sparse::new(label);
    sparse.git(&["checkout", "-q", "-b", "theirs"]);
    sparse.write("docs/a.txt", "their a\n");
    sparse.write("docs/added.txt", "their new file\n");
    fs::remove_file(sparse.repo.join("other/c.txt")).unwrap();
    sparse.git(&["add", "-A"]);
    sparse.git(&["commit", "-q", "-m", "theirs"]);
    sparse.git(&["checkout", "-q", "main"]);
    sparse.leave_out(CONE);
    sparse.git(&["merge", "-q", "--no-ff", "--no-commit", "theirs"]);
    assert!(!sparse.repo.join("docs").exists());
    sparse
}

#[test]
fn a_merge_in_progress_is_saved_with_the_files_left_out() {
    let sparse = merging("sparse-saved-merge");
    assert_eq!(sparse.saved(), ["M docs/a.txt", "A docs/added.txt", &format!("D {NOTE}"), "D other/c.txt"]);
    assert_eq!(sparse.text_saved_at("docs/a.txt"), "their a\n");
}

#[test]
fn malware_in_a_folder_left_out_is_not_saved() {
    let sparse = Sparse::new("sparse-saved-malware");
    for path in ["docs/fonts/README.md", "other/fonts/README.md"] {
        sparse.write(path, &font_note());
    }
    sparse.git(&["add", "docs"]);
    sparse.git(&["commit", "-q", "-m", "another note"]);
    sparse.git(&["add", "other"]);
    sparse.git(&["sparse-checkout", "set", "--cone", "lib"]);
    sparse.git(&["update-index", "--skip-worktree", "other/fonts/README.md"]);
    let _ = fs::remove_dir_all(sparse.repo.join("other"));
    sparse.write(EDITED, "after\n");
    assert_eq!(sparse.saved(), ["D docs/fonts/README.md", &format!("D {NOTE}"), &format!("M {EDITED}")]);
}

#[test]
fn what_you_put_in_a_place_left_out_is_saved() {
    let sparse = Sparse::new("sparse-saved-in-place");
    sparse.leave_out(CONE);
    sparse.write("docs", "a file where the folder was\n");
    sparse.write("other/c.txt", "my own c\n");
    assert_eq!(sparse.saved(), ["A docs", "D docs/a.txt", "D docs/deep/b.txt", &format!("D {NOTE}"), "M other/c.txt"]);
    assert_eq!(sparse.text_saved_at("docs"), "a file where the folder was\n");
}

#[test]
fn a_link_you_put_where_a_folder_was_left_out_is_saved() {
    let sparse = merging("sparse-saved-link");
    std::os::unix::fs::symlink("lib", sparse.repo.join("docs")).unwrap();
    assert_eq!(sparse.saved(), ["A docs", "D docs/a.txt", "D docs/deep/b.txt", &format!("D {NOTE}"), "D other/c.txt"]);
    assert_eq!(sparse.text_saved_at("docs"), "lib");
}

#[test]
fn a_file_you_told_git_to_skip_is_saved_as_you_have_it() {
    let sparse = Sparse::new("sparse-saved-by-hand");
    sparse.git(&["update-index", "--skip-worktree", EDITED]);
    sparse.write(EDITED, "my own settings\n");
    fs::remove_file(sparse.repo.join("lib/gone.txt")).unwrap();
    assert_eq!(sparse.saved(), ["D lib/gone.txt", &format!("D {NOTE}"), &format!("M {EDITED}")]);
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "git stops with a crash when a cone leaves out a file only announced to it")]
fn a_file_only_announced_to_git_in_a_folder_left_out_is_not_on_the_saved_branch() {
    for (at, form) in [CONE, SPARSE_INDEX, PATTERNS].into_iter().enumerate() {
        let sparse = Sparse::new(&format!("sparse-saved-announced-{at}"));
        sparse.write("docs/plan.txt", "not written yet\n");
        sparse.git(&["add", "-N", "docs/plan.txt"]);
        fs::remove_file(sparse.repo.join("docs/plan.txt")).unwrap();
        sparse.leave_out(form);
        sparse.write(EDITED, "after\n");
        assert_eq!(sparse.saved(), [format!("D {NOTE}"), format!("M {EDITED}")], "{form:?}");
    }
}

#[test]
fn a_staged_file_too_large_for_the_branch_is_said_to_be_still_staged() {
    let sparse = Sparse::new("sparse-saved-large");
    sparse.write("docs/large.txt", &"a line of text\n".repeat(150_000));
    sparse.git(&["add", "docs"]);
    sparse.git(&["sparse-checkout", "set", "--cone", "lib"]);
    sparse.git(&["update-index", "--skip-worktree", "docs/large.txt"]);
    let _ = fs::remove_dir_all(sparse.repo.join("docs"));
    sparse.write(EDITED, "after\n");
    let said = sparse.fixed().split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(said.contains("1 staged file(s) could not be put on the branch and are still staged"), "{said}");
    assert!(!said.contains("on disk only"), "{said}");
    assert_eq!(sparse.read(&["diff", "--cached", "--name-only", "HEAD"]).trim(), "docs/large.txt");
}

#[test]
fn a_link_in_place_of_a_folder_is_saved_as_the_link_and_not_as_what_it_leads_to() {
    for (at, form) in [None, Some(CONE), Some(SPARSE_INDEX), Some(PATTERNS)].into_iter().enumerate() {
        let sparse = Sparse::new(&format!("sparse-saved-link-same-names-{at}"));
        sparse.write("lib/a.txt", "another a\n");
        sparse.git(&["add", "-A"]);
        sparse.git(&["commit", "-q", "-m", "the same name in lib"]);
        match form {
            Some(form) => sparse.leave_out(form),
            None => fs::remove_dir_all(sparse.repo.join("docs")).unwrap(),
        }
        std::os::unix::fs::symlink("lib", sparse.repo.join("docs")).unwrap();
        assert_eq!(sparse.saved(), ["A docs", "D docs/a.txt", "D docs/deep/b.txt", &format!("D {NOTE}")], "{form:?}");
        assert_eq!(sparse.text_saved_at("docs"), "lib", "{form:?}");
    }
}
