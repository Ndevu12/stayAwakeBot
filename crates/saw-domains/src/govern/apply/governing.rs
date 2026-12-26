//! What one `saw govern apply` or `saw govern verdict` run works with: saw's own git and folders,
//! the records it reads and writes, and the folder's status record.

use std::fs;
use std::path::PathBuf;

use saw_engine::records::Records;
use saw_git::{Folders, Git};
use saw_platform::env::Environment;
use saw_platform::sandbox::Sandbox;
use saw_platform::sandbox::scratch::Scratch;
use saw_platform::sandbox::stores::Stores;

use super::super::no_hooks::no_hooks_folder;
use super::super::status::StatusRecords;

/// One run's git, scratch, records and status record.
pub struct Governing<'a> {
    pub git: &'a Git,
    pub scratch: &'a Scratch,
    pub records: &'a Records<'a>,
    pub stores: &'a Stores<'a>,
    pub status: &'a StatusRecords<'a>,
}

impl Governing<'_> {
    /// Make a place under this run's scratch where saw may make a repository, None when it cannot.
    pub fn new_place(&self, purpose: &str) -> Option<PathBuf> {
        self.scratch.new_dir(purpose, None).ok().map(|folder| folder.join("repo.git"))
    }
}

/// Run `work` with one run's git, records and status record made from the environment. None when
/// saw's own folders cannot be made.
pub fn with_governing<T>(environment: &Environment, work: impl FnOnce(&Governing<'_>) -> T) -> Option<T> {
    let sandbox = Sandbox::new(environment.clone());
    let scratch = sandbox.scratch();
    let neutral = scratch.new_dir("git neutral", None).ok()?.join("dir");
    fs::create_dir_all(&neutral).ok()?;
    let folders = Folders { empty_hooks: no_hooks_folder(environment).ok()?, neutral };
    let git = Git::new(folders, sandbox.env().os_variables().clone());
    let stores = sandbox.stores();
    let records_folder = stores.records_folder();
    let records = Records::new(&records_folder, &git);
    let status = StatusRecords { records: &records, folder: stores.govern_status() };
    Some(work(&Governing { git: &git, scratch, records: &records, stores: &stores, status: &status }))
}
