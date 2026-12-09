//! Tests for how the git grading compares and writes paths.

use saw_detect::matchers::git_exec_surface::{relative_to, shown, shown_path};

#[test]
fn a_path_is_written_as_python_writes_a_path() {
    assert_eq!(shown("/opt//repo/./x/"), "/opt/repo/x");
    assert_eq!(shown("//opt/x"), "//opt/x");
    assert_eq!(shown("///opt/x"), "/opt/x");
    assert_eq!(shown("a/../b"), "a/../b");
    assert_eq!(shown(""), ".");
}

#[test]
fn a_path_is_relative_only_to_a_folder_it_sits_in() {
    assert_eq!(relative_to("/opt/repo/.git/config", "/opt/repo").as_deref(), Some(".git/config"));
    assert_eq!(relative_to("/opt/repo", "/opt/repo").as_deref(), Some("."));
    assert_eq!(relative_to("/opt/repository", "/opt/repo"), None);
    assert_eq!(relative_to("//opt/repo/x", "/opt/repo"), None);
}

#[test]
fn a_path_outside_the_folder_names_the_home_folder_with_a_tilde() {
    assert_eq!(shown_path("/opt/repo/.git/../x", "/opt/repo", "/opt/home"), "x");
    assert_eq!(shown_path("/opt/home/bin/tool", "/opt/repo", "/opt/home/"), "~/bin/tool");
    assert_eq!(shown_path("/srv/x", "/opt/repo", "/opt/home"), "/srv/x");
}
