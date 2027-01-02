//! Tests for the audit of installed packages every matcher set holds, on every system saw runs on.

mod support {
    pub mod folder_readings;
}

use std::rc::Rc;

use saw_detect::dependencies::advisories::SharedAdvisories;
use saw_detect::dependencies::advisories::iso_time::Now;
use saw_detect::signatures::Signature;
use saw_engine::examiner::local::LocalTarget;
use saw_engine::examiner::registry::{MatcherInputs, every_matcher};
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_platform::sandbox::Isolated;
use support::folder_readings::{folder, options};

const NOW: Now = Now { utc_microseconds: 1_796_828_400_000_000, local_offset_seconds: 0 };

/// The name the audit of installed packages is registered under.
const INSTALLED_AUDIT: &str = "installed-package-audit";

#[test]
fn a_folder_holding_only_a_text_file_scans_clean_through_the_installed_audit() {
    let isolated = Isolated::new("registry-installed-audit").unwrap();
    isolated.file("project/readme.txt", b"hello\n").unwrap();
    let config = isolated.file("saw.yml", b"{}\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let every: Vec<Signature> = policy.signatures().every_signature().into_iter().cloned().collect();
    let env = isolated.sandbox().env();
    let inputs = MatcherInputs { every_signature: &every, environment: env, advisories: &SharedAdvisories::in_folder(isolated.path("advisories").unwrap(), NOW), warn: Rc::new(|_| {}) };
    let matchers = every_matcher(&inputs);
    let audit = matchers.get(INSTALLED_AUDIT).expect("the installed audit is registered");
    let project = isolated.path("project").unwrap();
    let target = LocalTarget::new(folder(&project, 2_000_000), &options(2_000_000), env.home(), None);
    let found = audit.scan(&target, policy.signatures().for_matcher(INSTALLED_AUDIT));
    assert!(found.as_ref().is_ok_and(Vec::is_empty), "{:?}", found.err());
}
