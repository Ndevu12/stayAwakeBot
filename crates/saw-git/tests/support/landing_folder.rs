//! A repository and the updates that land in it, for tests of what an update changes there.
#![allow(dead_code)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use saw_git::governed::FileChange;
use saw_git::governed::runs_from_the_folder::{Landing, top_of};
use saw_git::governed::written::changes_between;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

use crate::support::fixture_git;

pub struct Folder {
    pub git: Git,
    pub repo: PathBuf,
    isolated: Isolated,
}

impl Folder {
    pub fn new(name: &str) -> Folder {
        let isolated = Isolated::new(&format!("own-settings-{name}")).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let mut git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
        for name in ["HOME", "USERPROFILE", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"] {
            git.inherited.remove(&OsString::from(name));
        }
        git.inherited.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
        let made = isolated.folder("repo").unwrap();
        fixture_git(&git.inherited, &made, &["init", "-q", "-b", "main"], &[]);
        let repo = top_of(&git, &made).unwrap();
        Folder { git, repo, isolated }
    }

    pub fn with(mut self, name: &str, value: &Path) -> Folder {
        self.git.inherited.insert(name.into(), value.as_os_str().to_os_string());
        self
    }

    /// Make a folder that lies beside the repository.
    pub fn beside(&self, name: &str) -> PathBuf {
        self.isolated.folder(name).unwrap()
    }

    pub fn write(&self, at: &Path, text: &str) {
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        fs::write(at, text).unwrap();
    }

    pub fn commit(&self, files: &[(&str, &str)]) {
        for (name, text) in files {
            match text.strip_prefix("-> ") {
                Some(target) => self.link(&self.repo.join(name), target),
                None => self.write(&self.repo.join(name), text),
            }
        }
        fixture_git(&self.git.inherited, &self.repo, &["add", "-A"], &[]);
        fixture_git(&self.git.inherited, &self.repo, &["commit", "-q", "--allow-empty", "-m", "files"], &[]);
    }

    #[cfg(unix)]
    pub fn link(&self, at: &Path, target: &str) {
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, at).unwrap();
    }

    #[cfg(not(unix))]
    pub fn link(&self, _: &Path, _: &str) {
        unreachable!("links are tested on Unix");
    }

    /// Land these changes in the folder.
    pub fn landing(&self, changes: &[FileChange]) -> Landing {
        Landing::of(&self.git, &self.repo, &self.repo, changes).unwrap()
    }

    /// Land an update that leaves only these files, and keep the folder unchanged.
    pub fn landing_of(&self, files: &[(&str, &str)]) -> Landing {
        let run = |args: &[&str]| fixture_git(&self.git.inherited, &self.repo, args, &[]).trim().to_string();
        let before = run(&["rev-parse", "HEAD"]);
        run(&["rm", "-r", "-q", "-f", "--ignore-unmatch", "."]);
        self.commit(files);
        let after = run(&["rev-parse", "HEAD"]);
        run(&["reset", "-q", "--hard", &before]);
        self.landing(&changes_between(&self.git, &self.repo, &before, &after).unwrap())
    }
}
