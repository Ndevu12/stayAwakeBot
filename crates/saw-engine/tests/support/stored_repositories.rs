//! Builds the repositories the stored-version tests read: commits, Git LFS pointers and the objects
//! a repository keeps for them.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;

use saw_engine::examiner::local::GitAccess;
use saw_engine::policy::ScanOptions;
use saw_git::{Context, Folders, Git, Request, own};
use saw_platform::sandbox::Isolated;
use sha2::{Digest, Sha256};

const IDENTITY: [(&str, &str); 4] =
    [("GIT_AUTHOR_NAME", "t"), ("GIT_AUTHOR_EMAIL", "t@example.invalid"), ("GIT_COMMITTER_NAME", "t"), ("GIT_COMMITTER_EMAIL", "t@example.invalid")];

/// A repository made in a sandbox, and the git that reads it.
pub struct Repository<'a> {
    pub isolated: &'a Isolated,
    pub git: Git,
    pub root: PathBuf,
}

impl<'a> Repository<'a> {
    /// Make an empty repository on `main`. Takes the sandbox. Returns it.
    pub fn new(isolated: &'a Isolated) -> Repository<'a> {
        let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
        let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
        let root = isolated.folder("repo").unwrap();
        own(&root);
        let repository = Repository { isolated, git, root };
        repository.run(&["init", "-q", "-b", "main"]);
        repository
    }

    /// Run one git command in the repository. Takes the arguments. Returns its output.
    pub fn run(&self, args: &[&str]) -> String {
        let mut env: BTreeMap<OsString, OsString> = self.git.inherited.clone();
        env.extend(IDENTITY.iter().map(|(key, value)| (key.into(), value.into())));
        let mut request = Request::new(Context::SawOwned, Some(&self.root), args);
        request.env = Some(&env);
        String::from_utf8(self.git.output(&request).unwrap()).unwrap().trim().to_string()
    }

    /// Write files and commit them. Takes each path and its text.
    pub fn commit(&self, files: &[(&str, &str)]) {
        for (path, text) in files {
            fs::create_dir_all(self.root.join(path).parent().unwrap()).unwrap();
            fs::write(self.root.join(path), text).unwrap();
        }
        self.run(&["add", "-A"]);
        self.run(&["commit", "-q", "-m", "work"]);
    }

    /// Keep a Git LFS object in the repository's store. Takes its bytes.
    pub fn keep_lfs_object(&self, body: &[u8]) {
        let digest = sha256_hex(body);
        let folder = self.root.join(".git/lfs/objects").join(&digest[..2]).join(&digest[2..4]);
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join(digest), body).unwrap();
    }

    /// Give the git a reading asks, without a pass. Returns it.
    pub fn access(&self) -> GitAccess<'_> {
        GitAccess { git: &self.git, pass: None, scratch: self.isolated.sandbox().scratch() }
    }

    /// Build a scan's options. Takes the size limit. Returns them.
    pub fn options(&self, max_file_bytes: i64) -> ScanOptions {
        ScanOptions {
            exclude_dirs: BTreeSet::from([".git".to_string()]),
            keep_dirs: BTreeSet::new(),
            max_file_bytes,
            remote_clone_depth: 50,
            scan_build_outputs: false,
            deep: false,
            history: true,
            dependency_advisories: false,
            external_audit: false,
        }
    }
}

/// Write the Git LFS pointer that names some bytes. Takes the bytes. Returns the pointer.
pub fn lfs_pointer(body: &[u8]) -> String {
    format!("version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize {}\n", sha256_hex(body), body.len())
}

fn sha256_hex(body: &[u8]) -> String {
    Sha256::digest(body).iter().map(|byte| format!("{byte:02x}")).collect()
}
