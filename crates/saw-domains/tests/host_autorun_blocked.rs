//! A Windows shape search that runs out of steps stops the autorun audit: no entry is graded as
//! having no shape.

use std::path::Path;

use saw_domains::host::autorun::baseline::BaselineStore;
use saw_domains::host::autorun::entry::{AutorunEntry, DirectoryListing, WINDOWS_RUN_KEY};
use saw_domains::host::autorun::grade::{AttributionFacts, ContentJudges, SawHookScripts};
use saw_domains::host::autorun::{check_autorun, AutorunSources};
use saw_platform::files::LocalDisk;
use saw_platform::sandbox::Isolated;
use saw_utils::patterns::PatternError;

struct Unattributed;

impl AttributionFacts for Unattributed {
    fn attributed(&self) -> bool {
        false
    }
    fn signed(&self) -> Option<bool> {
        None
    }
    fn exec_class(&self) -> &str {
        "unknown"
    }
}

struct NoHooks;

impl SawHookScripts for NoHooks {
    fn is_pristine(&self, _script: &str) -> bool {
        false
    }
    fn claims_ours(&self, _script: &str) -> bool {
        false
    }
    fn in_managed_dir(&self, _path: &Path) -> bool {
        false
    }
}

#[test]
fn a_shape_search_out_of_steps_stops_the_audit() {
    let isolated = Isolated::new("autorun-blocked").expect("sandbox");
    let disk = LocalDisk::new(isolated.sandbox().env().home());
    let mut entry = AutorunEntry::new(WINDOWS_RUN_KEY, "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x");
    entry.argv = vec!["C:\\x.exe".to_string()];
    let out_of_steps = |_: &AutorunEntry| Err(PatternError::Exhausted("budget".to_string()));
    let judges = ContentJudges { saw_hooks: &NoHooks, windows_shapes: &out_of_steps, disk: &disk };
    let enumerate = move |_: &mut DirectoryListing| (vec![entry.clone()], Vec::new());
    let attribute = |_: &AutorunEntry| Unattributed;
    let sources = AutorunSources { enumerate: &enumerate, attribute: &attribute };
    let answer = check_autorun(&sources, &judges, &BaselineStore::for_environment(isolated.sandbox().env()));
    assert_eq!(answer, Err(PatternError::Exhausted("budget".to_string())));
}
