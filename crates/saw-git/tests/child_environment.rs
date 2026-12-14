//! Tests that git's environment is built from names keyed the way `os.environ` keys them.

use std::collections::BTreeMap;
use std::ffi::OsString;

use saw_git::contexts::child_env;
use saw_git::Context;

fn written(pairs: &[(&str, &str)]) -> BTreeMap<OsString, OsString> {
    pairs.iter().map(|(name, value)| (OsString::from(name), OsString::from(value))).collect()
}

#[cfg(windows)]
#[test]
fn a_location_or_setting_spelled_in_any_case_is_removed() {
    let inherited = written(&[("Git_Dir", "C:\\elsewhere"), ("git_config_parameters", "'a.b'='c'"), ("Path", "C:\\bin")]);
    for callers in [None, Some(&inherited)] {
        let env = child_env(Context::Untrusted, &inherited, callers, Some(&inherited), None, None);
        let names: Vec<String> = env.keys().map(|name| name.to_string_lossy().to_uppercase()).collect();
        assert!(!names.iter().any(|name| name == "GIT_DIR" || name == "GIT_CONFIG_PARAMETERS"), "{names:?}");
        assert!(env.contains_key(&OsString::from("PATH")));
    }
}

#[cfg(not(windows))]
#[test]
fn a_name_in_another_case_is_a_different_variable() {
    let inherited = written(&[("GIT_DIR", "/elsewhere"), ("Git_Dir", "/kept"), ("PATH", "/bin")]);
    let env = child_env(Context::Untrusted, &inherited, None, None, None, None);
    assert_eq!(env.get(&OsString::from("Git_Dir")), Some(&OsString::from("/kept")));
    assert_eq!(env.get(&OsString::from("GIT_DIR")), None);
}
