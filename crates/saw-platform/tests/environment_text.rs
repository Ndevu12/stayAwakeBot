//! Tests that the environment keeps a variable that is not UTF-8 in the operating system's form.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;

use saw_platform::env::Environment;
use saw_platform::sandbox::Isolated;

fn environment_with(isolated: &Isolated, added: &[(&str, OsString)]) -> Environment {
    let mut variables: BTreeMap<OsString, OsString> = isolated.sandbox().env().os_variables().clone();
    for (name, value) in added {
        variables.insert(OsString::from(name), value.clone());
    }
    Environment::from_os_variables(variables)
}

#[test]
fn a_utf8_environment_answers_as_it_did() {
    let isolated = Isolated::new("utf8-environment").unwrap();
    let given = isolated.sandbox().env();
    let mut variables = given.variables().clone();
    variables.insert("SAW_PROBE_VARIABLE".into(), "  /p/q  ".into());
    let from_text = Environment::from_variables(variables.clone());
    let from_os = Environment::from_os_variables(variables.iter().map(|(name, value)| (name.into(), value.into())).collect::<BTreeMap<OsString, OsString>>());
    assert_eq!(from_os.variables(), from_text.variables());
    assert_eq!(from_os.os_variables(), from_text.os_variables());
    assert_eq!(from_text.home(), PathBuf::from(&variables["HOME"]));
    assert_eq!(from_text.path("SAW_PROBE_VARIABLE"), Some(PathBuf::from("/p/q")));
    assert_eq!(from_text.untrimmed_path("SAW_PROBE_VARIABLE"), Some(PathBuf::from("  /p/q  ")));
    assert_eq!(from_text.text("SAW_PROBE_VARIABLE").and_then(|text| text.as_str().map(str::to_string)), Some("  /p/q  ".to_string()));
    assert_eq!(from_text.get("SAW_PROBE_VARIABLE").as_deref(), Some("/p/q"));
}

#[test]
fn a_name_is_keyed_the_way_os_environ_keys_it_here() {
    use saw_platform::env::environment_key;
    let keyed = environment_key(std::ffi::OsStr::new("Git_Dir"));
    if cfg!(windows) {
        assert_eq!(keyed, OsString::from("GIT_DIR"));
    } else {
        assert_eq!(keyed, OsString::from("Git_Dir"));
    }
}

#[test]
fn a_name_given_twice_keeps_the_value_of_its_first_entry() {
    use saw_platform::env::as_os_environ;
    let given = |pairs: &[(&str, &str)]| pairs.iter().map(|(name, value)| (OsString::from(name), OsString::from(value))).collect::<Vec<_>>();
    let held = as_os_environ(given(&[("no_proxy", "x"), ("HOME", "/h/first"), ("no_proxy", "googleapis.com"), ("HOME", "/h/second")]));
    assert_eq!(held, given(&[("no_proxy", "x"), ("HOME", "/h/first")]));
    let spellings = as_os_environ(given(&[("Path", "a"), ("PATH", "b"), ("Path", "c")]));
    if cfg!(windows) {
        assert_eq!(spellings, given(&[("PATH", "b")]));
    } else {
        assert_eq!(spellings, given(&[("Path", "a"), ("PATH", "b")]));
    }
    let env = Environment::from_os_variables(held);
    assert_eq!(env.os_value("no_proxy"), Some(std::ffi::OsStr::new("x")));
}

#[cfg(unix)]
mod not_utf8 {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::path::PathBuf;

    use saw_platform::account::{acting_for_with, Account};
    use saw_platform::sandbox::paths::expand_user_path_with;
    use saw_platform::sandbox::scratch::temp_folder;
    use saw_platform::sandbox::stores::Stores;
    use saw_platform::sandbox::Isolated;

    use super::environment_with;

    fn bytes(value: &[u8]) -> OsString {
        OsString::from_vec(value.to_vec())
    }

    #[test]
    fn each_folder_keeps_the_bytes_that_are_not_utf8() {
        let isolated = Isolated::new("not-utf8-folders").unwrap();
        let env = environment_with(&isolated, &[
            ("HOME", bytes(b"/home/b\xffd//")),
            ("XDG_CONFIG_HOME", bytes(b"  /c/\xfe  ")),
            ("XDG_CACHE_HOME", bytes(b"/k/\xff")),
            ("XDG_STATE_HOME", bytes(b" ")),
            ("TMPDIR", bytes(b"/t/\xff")),
            ("SAW_ADVISORY_CACHE_DIR", bytes(b"~/a\xff")),
        ]);
        assert_eq!(env.home(), PathBuf::from(bytes(b"/home/b\xffd")));
        assert_eq!(env.xdg_config_home(), PathBuf::from(bytes(b"/c/\xfe")));
        assert_eq!(env.xdg_state_home(), PathBuf::from(bytes(b"/home/b\xffd/.local/state")));
        assert_eq!(temp_folder(&env), PathBuf::from(bytes(b"/t/\xff")));
        let stores = Stores::new(&env);
        assert_eq!(stores.github_app(), PathBuf::from(bytes(b"  /c/\xfe  /saw/github-app.json")));
        assert_eq!(stores.advisories(), PathBuf::from(bytes(b"/home/b\xffd/a\xff")));
        assert_eq!(env.get("HOME"), None);
        assert!(!env.variables().contains_key("HOME"));
    }

    #[test]
    fn a_variable_reads_as_python_text_and_as_its_path() {
        let isolated = Isolated::new("not-utf8-variable").unwrap();
        let env = environment_with(&isolated, &[("SAW_PROBE_VARIABLE", bytes(b" a\x80b "))]);
        let text = env.text("SAW_PROBE_VARIABLE").unwrap();
        assert_eq!(text.code_points(), [0x20, 0x61, 0xdc80, 0x62, 0x20]);
        assert_eq!(env.path("SAW_PROBE_VARIABLE"), Some(PathBuf::from(bytes(b"a\x80b"))));
        assert_eq!(env.untrimmed_path("SAW_PROBE_VARIABLE"), Some(PathBuf::from(bytes(b" a\x80b "))));
        assert_eq!(env.os_value("SAW_PROBE_VARIABLE"), Some(bytes(b" a\x80b ").as_os_str()));
    }

    #[test]
    fn a_user_whose_name_is_not_utf8_is_looked_up_by_its_bytes() {
        let asked = std::cell::RefCell::new(Vec::new());
        let lookup = |name: &std::ffi::OsStr| {
            asked.borrow_mut().push(name.to_os_string());
            (name == bytes(b"b\xff").as_os_str()).then(|| PathBuf::from("/users/b//"))
        };
        let home = PathBuf::from("/home/me");
        assert_eq!(expand_user_path_with(&PathBuf::from(bytes(b"~b\xff/x\xfe")), &home, &lookup), PathBuf::from(bytes(b"/users/b/x\xfe")));
        assert_eq!(expand_user_path_with(&PathBuf::from(bytes(b"~c\xff")), &home, &lookup), PathBuf::from(bytes(b"~c\xff")));
        assert_eq!(expand_user_path_with(&PathBuf::from(bytes(b"~/\xff")), &home, &lookup), PathBuf::from(bytes(b"/home/me/\xff")));
        assert_eq!(asked.into_inner(), [bytes(b"b\xff"), bytes(b"c\xff")]);
    }

    #[test]
    fn names_differing_only_in_case_are_different_variables() {
        let isolated = Isolated::new("case-sensitive-names").unwrap();
        let env = environment_with(&isolated, &[("home", bytes(b"/elsewhere")), ("Saw_Probe_Variable", bytes(b"x"))]);
        assert_ne!(env.home(), PathBuf::from("/elsewhere"));
        assert_eq!(env.os_value("SAW_PROBE_VARIABLE"), None);
        assert_eq!(env.get("Saw_Probe_Variable").as_deref(), Some("x"));
    }

    #[test]
    fn a_login_name_that_is_not_utf8_is_read_as_python_holds_it() {
        let isolated = Isolated::new("not-utf8-login").unwrap();
        let env = environment_with(&isolated, &[("LOGNAME", bytes(b"d\xffev")), ("USER", bytes(b"other"))]);
        let name = saw_platform::host_names::login_name(&env).unwrap();
        assert_eq!(name.code_points(), [0x64, 0xdcff, 0x65, 0x76]);
    }

    #[test]
    fn a_ci_variable_that_is_not_utf8_is_on() {
        let isolated = Isolated::new("not-utf8-ci").unwrap();
        assert!(environment_with(&isolated, &[("CI", bytes(b"\xff"))]).is_ci());
        assert!(!environment_with(&isolated, &[("CI", bytes(b" off "))]).is_ci());
        assert!(!environment_with(&isolated, &[("CI", bytes(b" "))]).is_ci());
    }

    #[test]
    fn the_acting_account_keeps_a_home_that_is_not_utf8() {
        let isolated = Isolated::new("not-utf8-operator").unwrap();
        let env = environment_with(&isolated, &[("HOME", bytes(b"/home/\xff"))]);
        let nobody = |_: u32| -> Option<Account> { None };
        let operator = acting_for_with(&env, Some(501), &nobody, &|_: &str| None).unwrap();
        assert_eq!(operator.home, PathBuf::from(bytes(b"/home/\xff")));
    }
}

#[cfg(windows)]
mod unpaired_surrogates {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;

    use saw_platform::sandbox::Isolated;

    use super::environment_with;

    #[test]
    fn a_profile_with_an_unpaired_surrogate_is_kept() {
        let isolated = Isolated::new("unpaired-surrogate").unwrap();
        let profile = OsString::from_wide(&[0x43, 0x3a, 0x5c, 0xd800, 0x78]);
        let env = environment_with(&isolated, &[("USERPROFILE", profile.clone()), ("SAW_PROBE_VARIABLE", OsString::from_wide(&[0x20, 0xdc00, 0x20]))]);
        assert_eq!(env.home(), PathBuf::from(&profile));
        assert_eq!(env.text("SAW_PROBE_VARIABLE").unwrap().code_points(), [0x20, 0xdc00, 0x20]);
        assert_eq!(env.path("SAW_PROBE_VARIABLE"), Some(PathBuf::from(OsString::from_wide(&[0xdc00]))));
        assert_eq!(env.get("USERPROFILE"), None);
    }

    #[test]
    fn a_name_is_matched_whatever_its_case() {
        let isolated = Isolated::new("case-blind-names").unwrap();
        let env = environment_with(&isolated, &[("userProfile", OsString::from("C:\\Users\\me")), ("Saw_Probe_Variable", OsString::from(" x "))]);
        assert_eq!(env.home(), PathBuf::from("C:\\Users\\me"));
        assert_eq!(env.get("saw_probe_variable").as_deref(), Some("x"));
        assert_eq!(env.os_value("SAW_PROBE_VARIABLE"), Some(OsString::from(" x ").as_os_str()));
        assert!(env.os_variables().contains_key(&OsString::from("USERPROFILE")));
    }
}
