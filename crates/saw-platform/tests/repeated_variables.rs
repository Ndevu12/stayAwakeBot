//! Tests that the environment knows which names it was given more than once.

use std::collections::BTreeSet;
use std::ffi::OsString;

use saw_platform::env::Environment;

fn given(pairs: &[(&str, &str)]) -> Environment {
    Environment::from_os_variables(pairs.iter().map(|(name, value)| (OsString::from(name), OsString::from(value))).collect::<Vec<_>>())
}

#[test]
fn a_name_given_twice_is_repeated_and_one_given_once_is_not() {
    let env = given(&[("GIT_CONFIG_VALUE_0", "cache"), ("HOME", "/h"), ("GIT_CONFIG_VALUE_0", "libsecret")]);
    assert_eq!(env.repeated_names(), &BTreeSet::from([OsString::from("GIT_CONFIG_VALUE_0")]));
    assert!(given(&[("HOME", "/h"), ("PATH", "/bin")]).repeated_names().is_empty());
}

#[test]
fn names_that_are_one_variable_here_are_repeated_when_both_are_given() {
    let env = given(&[("Git_Dir", "/a"), ("GIT_DIR", "/b")]);
    if cfg!(windows) {
        assert_eq!(env.repeated_names(), &BTreeSet::from([OsString::from("GIT_DIR")]));
    } else {
        assert!(env.repeated_names().is_empty());
    }
}
