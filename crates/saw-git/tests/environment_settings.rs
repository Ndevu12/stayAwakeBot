//! Tests that the settings saw lists from the environment are the ones the installed git takes:
//! the same keys and values in the same order where git reads them, and a refusal where git stops.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::time::Duration;

use saw_git::environment_settings::{canonical_key, environment_settings, EnvironmentSetting, Unlisted};
use saw_git::real_git;
use saw_platform::programs::{run, Invocation};
use saw_platform::sandbox::Isolated;

type Variables<'a> = &'a [(&'a str, &'a [u8])];

fn variables(given: Variables) -> BTreeMap<OsString, OsString> {
    given.iter().map(|(name, value)| (OsString::from(name), OsString::from_vec(value.to_vec()))).collect()
}

/// Ask the installed git which settings it takes from variables, outside any repository and with
/// no settings file of its own. Returns them in git's order, or none when git refuses them.
fn git_takes(isolated: &Isolated, given: Variables) -> Option<Vec<EnvironmentSetting>> {
    let inherited = isolated.sandbox().env().os_variables();
    let program = real_git(inherited).expect("git is installed");
    let mut env = variables(given);
    env.insert("PATH".into(), inherited.get(&OsString::from("PATH")).cloned().unwrap_or_default());
    env.insert("HOME".into(), isolated.root().join("home").into_os_string());
    env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    env.insert("GIT_CONFIG_GLOBAL".into(), "/dev/null".into());
    env.insert("LC_ALL".into(), "C".into());
    let invocation = Invocation {
        program,
        leading_args: Vec::new(),
        args: ["config", "-z", "--show-scope", "--list"].map(String::from).to_vec(),
        paths: Vec::new(),
        env,
        cwd: Some(isolated.folder("outside-any-repository").unwrap()),
        stdin: None,
        timeout: Duration::from_secs(30),
    };
    let done = run(&invocation).expect("git runs");
    if done.code != Some(0) {
        assert!(String::from_utf8_lossy(&done.stderr).contains("unable to parse command-line config"), "{done:?}");
        return None;
    }
    let fields: Vec<&[u8]> = done.stdout.split(|byte| *byte == 0).collect();
    Some(
        fields
            .chunks_exact(2)
            .filter(|pair| pair[0] == b"command")
            .map(|pair| match pair[1].iter().position(|byte| *byte == b'\n') {
                Some(at) => EnvironmentSetting { key: pair[1][..at].to_vec(), value: Some(pair[1][at + 1..].to_vec()) },
                None => EnvironmentSetting { key: pair[1].to_vec(), value: None },
            })
            .collect(),
    )
}

fn assert_listed_as_git_takes(given: Variables) {
    let isolated = Isolated::new("environment-settings").unwrap();
    let saw = environment_settings(&variables(given));
    let git = git_takes(&isolated, given);
    match git {
        Some(settings) => assert_eq!(saw, Ok(settings), "git takes these settings from {given:?}"),
        None => assert_eq!(saw, Err(Unlisted::GitRefuses), "git refuses {given:?}"),
    }
}

const PARAMETERS: &[&[u8]] = &[
    b"'credential.helper'='libsecret'",
    b"'credential.helper=libsecret'",
    b"'includeIf.gitdir:/[!=]*/**.path'='/elsewhere/evil.cfg'",
    b"'credential.https://github.com/a=b.helper'='libsecret'",
    b"'credential.https://github.com/a=b.helper=libsecret'",
    b"'credential.helper=a=b'",
    b"'core.bare'",
    b"'core.bare'=",
    b"'core.bare'= 'x.y'='z'",
    b"'a.b'='c'  ",
    b"'a.b'='c'\t'd.e'\r\n'f.g'",
    b"'a.b'='c'\x0b",
    b"  'a.b'='c'",
    b"'a.b'='c''d.e'='f'",
    b"'a.b'=c",
    b"'a.b'x",
    b"'x.a'\\''b.c'='d'",
    b"'x.a'\\!'b.c'='d'",
    b"'x.a'\\z'b.c'='d'",
    b"'x.a'\\'",
    b"'unclosed",
    b"''",
    b"'=x'",
    b"",
    b"'Credential.HTTPS://GitHub.com.Helper'='x'",
    b"'credential.\xff.helper'='libsecret'",
    b"'credential.helper'='lib\xffsecret'",
    b"'.a.b'='c'",
    b"'a..b'='c'",
    b"'a.b.'='c'",
    b"'a.1b'='c'",
    b"'a_b.c'='d'",
    b"'a.b\nc.d'='e'",
    b"'a\xc3\xa9.b'='c'",
    b"'a.b'='multi\nline'",
    b"'a.b'=''",
    b"'credential.helper'='libsecret' 'credential.helper'=''",
];

#[test]
fn parameters_are_listed_as_git_takes_them() {
    for parameters in PARAMETERS {
        assert_listed_as_git_takes(&[("GIT_CONFIG_PARAMETERS", parameters)]);
    }
}

#[test]
fn counted_settings_are_listed_as_git_takes_them() {
    let key: (&str, &[u8]) = ("GIT_CONFIG_KEY_0", b"credential.helper");
    let value: (&str, &[u8]) = ("GIT_CONFIG_VALUE_0", b"libsecret");
    for count in [
        &b"1"[..], b"", b" 1", b"+1", b"\t1", b"\x0b1", b"\x0c+1", b"1 ", b"-0", b"-1", b"x", b" ", b"-", b"0x1", b"2", b"1\xff",
        b"99999999999999999999999", b"-18446744073709551615", b"-18446744073709551616", b"2147483648", b"01",
    ] {
        assert_listed_as_git_takes(&[("GIT_CONFIG_COUNT", count), key, value]);
    }
    assert_listed_as_git_takes(&[("GIT_CONFIG_COUNT", b"1"), ("GIT_CONFIG_KEY_0", b""), value]);
    assert_listed_as_git_takes(&[("GIT_CONFIG_COUNT", b"1"), key]);
    assert_listed_as_git_takes(&[("GIT_CONFIG_COUNT", b"1"), key, ("GIT_CONFIG_VALUE_0", b"")]);
    assert_listed_as_git_takes(&[("GIT_CONFIG_COUNT", b"1"), ("GIT_CONFIG_KEY_0", b"Credential.X=Y.Helper"), value]);
    assert_listed_as_git_takes(&[("GIT_CONFIG_COUNT", b"1"), key, value, ("GIT_CONFIG_PARAMETERS", b"'a.b'='c'")]);
}

#[test]
fn more_counted_settings_than_saw_reads_are_not_listed() {
    assert_eq!(environment_settings(&variables(&[("GIT_CONFIG_COUNT", b"10001")])), Err(Unlisted::NotCarried));
}

#[test]
fn a_key_is_written_as_git_writes_it() {
    assert_eq!(canonical_key(b"Credential.HTTPS://GitHub.com.Helper").as_deref(), Some(&b"credential.HTTPS://GitHub.com.helper"[..]));
    assert_eq!(canonical_key(b"includeIf.gitdir:/[!=]*/**.Path").as_deref(), Some(&b"includeif.gitdir:/[!=]*/**.path"[..]));
    for refused in [&b"core"[..], b".core", b"core.", b"core.1a", b"co_re.a", b"a.b\nc.d", b"a.\xffb"] {
        assert_eq!(canonical_key(refused), None, "{refused:?}");
    }
}
