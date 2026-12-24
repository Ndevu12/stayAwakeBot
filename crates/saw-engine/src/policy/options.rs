//! The reading settings a policy gives every examination, from the config's `settings` and the
//! command's own switches.

use std::collections::BTreeSet;

use saw_utils::data_value::Value;

use super::settings::{folder_names, switch};

const SAW_FOLDER: &str = ".saw";
const LEFT_OUT_BY_DEFAULT: [&str; 5] = [".git", "node_modules", ".next", "dist", "build"];
const BUILD_OUTPUT_FOLDERS: [&str; 4] = ["dist", "build", "out", ".next"];

/// What every examination under a policy reads, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOptions {
    pub exclude_dirs: BTreeSet<String>,
    /// Whether `exclude_dirs` was named in place of the default list, by the config or a caller.
    pub exclude_dirs_named: bool,
    pub keep_dirs: BTreeSet<String>,
    pub max_file_bytes: i64,
    pub remote_clone_depth: i64,
    pub scan_build_outputs: bool,
    pub deep: bool,
    pub history: bool,
    /// Judge the files of every branch, each as if it were checked out.
    pub branches: bool,
    pub dependency_advisories: bool,
    pub external_audit: bool,
}

/// The switches a command was given that widen or narrow what a policy reads, and the worker
/// count it was given.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Switches {
    pub no_advisories: bool,
    pub external_audit: bool,
    pub deep: bool,
    pub history: bool,
    pub branches: bool,
    pub jobs: Option<u64>,
    /// Read saw's harmless test marker like any other text, for a command that removes what it finds.
    pub without_test_signatures: bool,
}

/// A setting main stops on: its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnusableSetting(pub &'static str);

impl Default for ScanOptions {
    /// The reading settings of a run that reads no config.
    fn default() -> ScanOptions {
        scan_options(None, Switches::default()).unwrap_or_else(|_| unreachable!("the defaults are usable"))
    }
}

/// Build the reading settings. Takes the config's `settings` and the command's switches. Returns
/// the settings, or the setting main stops on.
pub(super) fn scan_options(settings: Option<&Value>, switches: Switches) -> Result<ScanOptions, UnusableSetting> {
    let setting = |name: &str| settings.and_then(|settings| settings.get(name));
    let folders = |name: &'static str, default: &[&str]| match setting(name) {
        None => Ok(default.iter().map(|folder| (*folder).to_string()).collect()),
        Some(value) => folder_names(&value).ok_or(UnusableSetting(name)),
    };
    let number = |name: &'static str, default: i64| match setting(name) {
        None => Ok(default),
        Some(value) => value.whole_number().ok_or(UnusableSetting(name)),
    };
    let scan_build_outputs = switch(setting("scan_build_outputs").as_ref(), false);
    let mut exclude_dirs: BTreeSet<String> = folders("exclude_dirs", &LEFT_OUT_BY_DEFAULT)?;
    if scan_build_outputs {
        exclude_dirs.retain(|folder| !BUILD_OUTPUT_FOLDERS.contains(&folder.as_str()));
    }
    exclude_dirs.remove(SAW_FOLDER);
    Ok(ScanOptions {
        exclude_dirs,
        exclude_dirs_named: setting("exclude_dirs").is_some(),
        keep_dirs: folders("keep_dirs", &[])?,
        max_file_bytes: number("max_file_bytes", 2_000_000)?,
        remote_clone_depth: number("remote_clone_depth", 50)?,
        scan_build_outputs,
        deep: switches.deep || switch(setting("deep").as_ref(), false),
        history: switches.history || switch(setting("history").as_ref(), false),
        branches: switches.branches,
        dependency_advisories: !switches.no_advisories && switch(setting("dependency_advisories").as_ref(), true),
        external_audit: switches.external_audit || switch(setting("external_audit").as_ref(), false),
    })
}
