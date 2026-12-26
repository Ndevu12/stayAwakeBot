//! Tests for picking the changes of an update that git reads the operator's own settings through.

mod support;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use saw_git::governed::FileChange;
use saw_git::governed::runs_from_the_folder::{own_settings_files, top_of};
use saw_git::governed::written::changes_between;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

struct Folder {
    git: Git,
    repo: PathBuf,
    isolated: Isolated,
}

impl Folder {
    fn new(name: &str) -> Folder {
        let isolated = Isolated::new(&format!("own-settings-{name}")).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let mut git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
        for name in ["HOME", "USERPROFILE", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"] {
            git.inherited.remove(&OsString::from(name));
        }
        git.inherited.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
        let made = isolated.folder("repo").unwrap();
        support::fixture_git(&git.inherited, &made, &["init", "-q", "-b", "main"], &[]);
        let repo = top_of(&git, &made).unwrap();
        Folder { git, repo, isolated }
    }

    fn with(mut self, name: &str, value: &Path) -> Folder {
        self.git.inherited.insert(name.into(), value.as_os_str().to_os_string());
        self
    }

    /// Make a folder that lies beside the repository.
    fn beside(&self, name: &str) -> PathBuf {
        self.isolated.folder(name).unwrap()
    }

    fn write(&self, at: &Path, text: &str) {
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        fs::write(at, text).unwrap();
    }

    fn commit(&self, files: &[(&str, &str)]) {
        for (name, text) in files {
            match text.strip_prefix("-> ") {
                Some(target) => self.link(&self.repo.join(name), target),
                None => self.write(&self.repo.join(name), text),
            }
        }
        support::fixture_git(&self.git.inherited, &self.repo, &["add", "-A"], &[]);
        support::fixture_git(&self.git.inherited, &self.repo, &["commit", "-q", "--allow-empty", "-m", "files"], &[]);
    }

    #[cfg(unix)]
    fn link(&self, at: &Path, target: &str) {
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, at).unwrap();
    }

    #[cfg(not(unix))]
    fn link(&self, _: &Path, _: &str) {
        unreachable!("links are tested on Unix");
    }

    /// Pick from an update that leaves only these files, and keep the folder unchanged.
    fn picked(&self, files: &[(&str, &str)]) -> Vec<String> {
        let run = |args: &[&str]| support::fixture_git(&self.git.inherited, &self.repo, args, &[]).trim().to_string();
        let before = run(&["rev-parse", "HEAD"]);
        run(&["rm", "-r", "-q", "-f", "--ignore-unmatch", "."]);
        self.commit(files);
        let after = run(&["rev-parse", "HEAD"]);
        run(&["reset", "-q", "--hard", &before]);
        let changes = changes_between(&self.git, &self.repo, &before, &after).unwrap();
        own_settings_files(&self.git, &self.repo, &self.repo, &changes).unwrap()
    }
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
    own_settings_files(&folder.git, &folder.repo, &folder.repo, &written(&CHANGED)).unwrap()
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
    assert!(own_settings_files(&folder.git, &folder.repo, &folder.repo, &written(&CHANGED)).unwrap().is_empty());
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
    assert_eq!(folder.picked(&[("a.txt", "one\n")]), [".gitconfig"]);
    assert!(folder.picked(&[(".gitconfig", "[a]\n\tb = 1\n"), ("a.txt", "two\n")]).is_empty());
}

#[test]
fn a_plain_file_at_the_name_of_a_settings_folder_holds_no_settings() {
    let folder = Folder::new("plain");
    let repo = folder.repo.clone();
    let folder = folder.with("HOME", &repo);
    folder.commit(&[(".config", "one\n")]);
    assert!(folder.picked(&[(".config", "two\n")]).is_empty());
}

#[test]
fn a_file_your_settings_include_counts_also_with_a_space_in_its_place() {
    let folder = Folder::new("included");
    let home = folder.beside("own-home");
    let folder = folder.with("HOME", &home);
    folder.write(&home.join(".gitconfig"), &format!("[include]\n\tpath = \"{}\"\n", folder.repo.join("my settings/git").display().to_string().replace('\\', "/")));
    folder.commit(&[("a.txt", "one\n")]);
    assert_eq!(folder.picked(&[("a.txt", "one\n"), ("my settings/git", "[a]\n\tb = 1\n")]), ["my settings/git"]);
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
        assert_eq!(folder.picked(&[("dotfiles/gitconfig", "-> ../notes/one"), ("notes/one", "# 3\n"), ("notes/two", "# 4\n")]), ["notes/one"]);
        assert_eq!(folder.picked(&[("dotfiles/gitconfig", "-> ../notes/two"), ("notes/one", "# 1\n"), ("notes/two", "# 4\n")]), ["dotfiles/gitconfig", "notes/two"]);
    }

    #[test]
    fn a_link_that_becomes_a_folder_of_its_own_counts_with_the_file_in_it() {
        let folder = Folder::new("becomes-folder");
        let repo = folder.repo.clone();
        let folder = folder.with("HOME", &repo);
        folder.commit(&[(".config", "-> dot"), ("dot/git/config", "# 1\n")]);
        assert_eq!(folder.picked(&[(".config/git/config", "# 2\n"), ("dot/git/config", "# 1\n")]), [".config", ".config/git/config"]);
        assert_eq!(folder.picked(&[(".config", "-> other"), ("dot/git/config", "# 1\n"), ("other/git/config", "# 2\n")]), [".config", "other/git/config"]);
    }

    #[test]
    fn a_folder_that_becomes_a_link_counts_with_the_file_it_leads_to() {
        let folder = Folder::new("becomes-link");
        let repo = folder.repo.clone();
        let folder = folder.with("HOME", &repo);
        folder.commit(&[("a.txt", "one\n")]);
        assert_eq!(folder.picked(&[(".config", "-> dot"), ("a.txt", "one\n"), ("dot/git/config", "# 1\n")]), [".config", "dot/git/config"]);
    }
}
