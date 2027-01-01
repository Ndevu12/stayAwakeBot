//! Tests that saw's own files lie below the home folder on every system, and that `~` names it there.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use saw_platform::env::Environment;
use saw_platform::sandbox::paths::{expand_user, expand_user_path};
use saw_platform::sandbox::stores::Stores;

const HOME: &str = if cfg!(windows) { r"C:\Users\user" } else { "/home/user" };

#[test]
fn each_of_saws_files_has_a_whole_path_below_the_home_folder() {
    let variable = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    let environment = Environment::from_variables(BTreeMap::from([(variable.to_string(), HOME.to_string())]));
    let stores = Stores::new(&environment);
    let places = [
        stores.records_folder(),
        stores.hooks(),
        stores.hook_install(),
        stores.kept_reports(),
        stores.autorun_baseline(),
        stores.amend_state("owner/repo"),
        stores.advisories(),
        stores.github_app(),
        stores.github_app_earlier(),
        stores.watch_install(),
        stores.govern_status(),
    ];
    for place in places {
        assert!(place.is_absolute() && place.starts_with(HOME), "{place:?}");
    }
}

#[test]
fn a_path_after_the_home_sign_lies_in_the_home_folder() {
    let below: PathBuf = Path::new(HOME).join("Projects");
    let typed: &[&str] = if cfg!(windows) { &["~/Projects", r"~\Projects"] } else { &["~/Projects"] };
    for given in typed {
        assert_eq!(expand_user(given, Path::new(HOME)), below, "{given}");
        assert_eq!(expand_user_path(Path::new(given), Path::new(HOME)), below, "{given}");
    }
}

#[cfg(unix)]
#[test]
fn a_backslash_after_the_home_sign_is_a_part_of_the_name_where_it_separates_nothing() {
    assert_eq!(expand_user(r"~\Projects", Path::new(HOME)), PathBuf::from(r"~\Projects"));
}
