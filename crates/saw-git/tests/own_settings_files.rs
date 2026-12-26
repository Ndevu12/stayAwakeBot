//! Tests for picking the changes of an update that git reads the operator's own settings through.

#[path = "support/landing_folder.rs"]
mod landing_folder;
mod support;

use std::path::PathBuf;

use landing_folder::Folder;
use saw_git::governed::FileChange;
use saw_git::governed::runs_from_the_folder::own_settings_files;

fn picked(folder: &Folder, files: &[(&str, &str)]) -> Vec<String> {
    own_settings_files(&folder.git, &folder.repo, &folder.landing_of(files)).unwrap()
}

/// An update that writes each of these files anew.
fn written(files: &[&str]) -> Vec<FileChange> {
    files.iter().map(|path| FileChange { path: path.as_bytes().to_vec(), mode: "100644".into(), blob: String::new() }).collect()
}

const CHANGED: [&str; 7] = [".config/git/config", ".gitconfig", "home/.config/git/config", "home/.gitconfig", "notes/gitconfig", "sub/.gitconfig", "sub/.config"];

fn picked_with(name: &str, value: &str) -> Vec<String> {
    let folder = Folder::new("place");
    let value = value.strip_prefix("REPO").map_or_else(|| PathBuf::from(value), |rest| folder.repo.join(rest.trim_start_matches('/')));
    let folder = folder.with(name, &value);
    own_settings_files(&folder.git, &folder.repo, &folder.landing(&written(&CHANGED))).unwrap()
}

#[test]
fn a_home_folder_in_the_repository_has_its_settings_files_there() {
    assert_eq!(picked_with("HOME", "REPO"), [".config/git/config", ".gitconfig"]);
    assert_eq!(picked_with("HOME", "REPO/home"), ["home/.config/git/config", "home/.gitconfig"]);
    assert_eq!(picked_with("XDG_CONFIG_HOME", "REPO/.config"), [".config/git/config"]);
    assert_eq!(picked_with("GIT_CONFIG_GLOBAL", "REPO/notes/gitconfig"), ["notes/gitconfig"]);
}

#[test]
fn a_home_folder_elsewhere_has_no_settings_file_in_the_repository() {
    let folder = Folder::new("elsewhere");
    let home = folder.beside("own-home");
    let folder = folder.with("HOME", &home);
    assert!(own_settings_files(&folder.git, &folder.repo, &folder.landing(&written(&CHANGED))).unwrap().is_empty());
}

#[test]
fn a_relative_home_folder_is_found_from_every_folder() {
    assert_eq!(picked_with("HOME", "."), [".config/git/config", ".gitconfig", "home/.config/git/config", "home/.gitconfig", "sub/.gitconfig"]);
    assert_eq!(picked_with("HOME", "../home"), ["home/.config/git/config", "home/.gitconfig"]);
}

#[test]
fn a_settings_file_an_update_removes_counts() {
    let folder = Folder::new("removed");
    let repo = folder.repo.clone();
    let folder = folder.with("HOME", &repo);
    folder.commit(&[(".gitconfig", "[a]\n\tb = 1\n"), ("a.txt", "one\n")]);
    assert_eq!(picked(&folder, &[("a.txt", "one\n")]), [".gitconfig"]);
    assert!(picked(&folder, &[(".gitconfig", "[a]\n\tb = 1\n"), ("a.txt", "two\n")]).is_empty());
}

#[test]
fn a_plain_file_at_the_name_of_a_settings_folder_holds_no_settings() {
    let folder = Folder::new("plain");
    let repo = folder.repo.clone();
    let folder = folder.with("HOME", &repo);
    folder.commit(&[(".config", "one\n")]);
    assert!(picked(&folder, &[(".config", "two\n")]).is_empty());
}

#[test]
fn a_file_your_settings_include_counts_also_with_a_space_in_its_place() {
    let folder = Folder::new("included");
    let home = folder.beside("own-home");
    let folder = folder.with("HOME", &home);
    folder.write(&home.join(".gitconfig"), &format!("[include]\n\tpath = \"{}\"\n", folder.repo.join("my settings/git").display().to_string().replace('\\', "/")));
    folder.commit(&[("a.txt", "one\n")]);
    assert_eq!(picked(&folder, &[("a.txt", "one\n"), ("my settings/git", "[a]\n\tb = 1\n")]), ["my settings/git"]);
}

#[test]
fn a_file_included_by_one_that_does_not_apply_yet_counts() {
    let folder = Folder::new("nested");
    let home = folder.beside("own-home");
    let folder = folder.with("HOME", &home);
    let in_repo = folder.repo.join("team/git").display().to_string().replace('\\', "/");
    folder.write(&home.join(".gitconfig"), "[includeIf \"onbranch:team\"]\n\tpath = work.inc\n");
    folder.write(&home.join("work.inc"), &format!("[include]\n\tpath = \"{in_repo}\"\n"));
    folder.commit(&[("a.txt", "one\n"), ("team/git", "# 1\n")]);
    assert_eq!(picked(&folder, &[("a.txt", "two\n"), ("team/git", "# 2\n")]), ["team/git"]);
}

#[test]
fn a_file_that_takes_the_place_of_a_settings_folder_counts() {
    let folder = Folder::new("folder-to-file");
    let repo = folder.repo.clone();
    let folder = folder.with("HOME", &repo);
    folder.commit(&[(".gitignore", "/.config\n")]);
    let landing = folder.landing_of(&[(".gitignore", "\n"), (".config", "one\n")]);
    folder.write(&repo.join(".config/git/config"), "# 1\n");
    assert_eq!(own_settings_files(&folder.git, &folder.repo, &landing).unwrap(), [".config"]);
}

#[cfg(unix)]
mod through_links {
    use super::*;

    #[test]
    fn the_file_a_linked_settings_file_leads_to_and_each_link_on_the_way_count() {
        let folder = Folder::new("links");
        let home = folder.beside("own-home");
        folder.link(&home.join(".gitconfig"), &folder.repo.join("dotfiles/gitconfig").display().to_string());
        let folder = folder.with("HOME", &home);
        folder.commit(&[("dotfiles/gitconfig", "-> ../notes/one"), ("notes/one", "# 1\n"), ("notes/two", "# 2\n")]);
        assert_eq!(picked(&folder, &[("dotfiles/gitconfig", "-> ../notes/one"), ("notes/one", "# 3\n"), ("notes/two", "# 4\n")]), ["notes/one"]);
        assert_eq!(picked(&folder, &[("dotfiles/gitconfig", "-> ../notes/two"), ("notes/one", "# 1\n"), ("notes/two", "# 4\n")]), ["dotfiles/gitconfig", "notes/two"]);
    }

    #[test]
    fn a_link_that_becomes_a_folder_of_its_own_counts_with_the_file_in_it() {
        let folder = Folder::new("becomes-folder");
        let repo = folder.repo.clone();
        let folder = folder.with("HOME", &repo);
        folder.commit(&[(".config", "-> dot"), ("dot/git/config", "# 1\n")]);
        assert_eq!(picked(&folder, &[(".config/git/config", "# 2\n"), ("dot/git/config", "# 1\n")]), [".config", ".config/git/config"]);
        assert_eq!(picked(&folder, &[(".config", "-> other"), ("dot/git/config", "# 1\n"), ("other/git/config", "# 2\n")]), [".config", "other/git/config"]);
    }

    #[test]
    fn a_folder_that_becomes_a_link_counts_with_the_file_it_leads_to() {
        let folder = Folder::new("becomes-link");
        let repo = folder.repo.clone();
        let folder = folder.with("HOME", &repo);
        folder.commit(&[("a.txt", "one\n")]);
        assert_eq!(picked(&folder, &[(".config", "-> dot"), ("a.txt", "one\n"), ("dot/git/config", "# 1\n")]), [".config", "dot/git/config"]);
    }
}
