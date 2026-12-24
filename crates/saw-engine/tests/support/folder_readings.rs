//! Builds the folders and scan options the folder-reading tests read with.

use std::collections::BTreeSet;
use std::path::Path;

use saw_engine::examiner::folder::Folder;
use saw_engine::policy::ScanOptions;

pub fn options(max_file_bytes: i64) -> ScanOptions {
    ScanOptions {
        exclude_dirs: BTreeSet::from(["node_modules".to_string()]),
        exclude_dirs_named: false,
        keep_dirs: BTreeSet::new(),
        max_file_bytes,
        remote_clone_depth: 50,
        scan_build_outputs: false,
        deep: false,
        history: false,
        branches: false,
        dependency_advisories: false,
        external_audit: false,
    }
}

pub fn folder(root: &Path, max_file_bytes: i64) -> Folder {
    Folder::new(root.to_path_buf(), "folder".into(), None, &options(max_file_bytes))
}
