//! Tests that a GitHub clone tries HTTPS then SSH, and that saw's token reaches git in a header
//! setting of its environment alone: never in the arguments, the address or a printed form.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use saw_git::calls::REV_PARSE_REVISION;
use saw_git::remote::{GitRunner, GithubCloner, GithubToken, https_settings};
use saw_git::{Folders, GitError, Request, prepare};
use saw_platform::programs::{Finished, Invocation};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::base64::encode_base64;

const SLUG: &str = "your-org/your-repo";
const HTTPS_URL: &str = "https://github.com/your-org/your-repo.git";

/// Build a token no service issued, at runtime.
fn fake_token() -> String {
    ["not", "a", "real", "token", &std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().subsec_nanos().to_string()].join("_")
}

/// Runs no git: prepares each request the way git would receive it, keeps it, and answers whether the
/// transport its address names succeeds.
struct Recording {
    inherited: BTreeMap<OsString, OsString>,
    folders: Folders,
    succeeds: fn(&str) -> bool,
    seen: Mutex<Vec<Seen>>,
}

/// One request a recording runner was given: its printed form and what git would receive.
struct Seen {
    shown: String,
    invocation: Invocation,
}

impl GitRunner for Recording {
    fn run(&self, request: &Request<'_>) -> Result<Finished, GitError> {
        let invocation = prepare(request, Some(Path::new("/usr/bin/git")), &self.folders, &self.inherited)?;
        let address = invocation.args.iter().find(|word| word.contains("github.com")).cloned().unwrap_or_default();
        let code = if (self.succeeds)(&address) { 0 } else { 128 };
        self.seen.lock().unwrap().push(Seen { shown: format!("{request:?}"), invocation });
        Ok(Finished { code: Some(code), stdout: Vec::new(), stderr: Vec::new() })
    }

    fn inherited(&self) -> &BTreeMap<OsString, OsString> {
        &self.inherited
    }
}

fn recording(isolated: &Isolated, succeeds: fn(&str) -> bool, extra: &[(&str, &str)]) -> Recording {
    let mut inherited = isolated.sandbox().env().os_variables().clone();
    inherited.extend(extra.iter().map(|(key, value)| (OsString::from(key), OsString::from(value))));
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    Recording { inherited, folders, succeeds, seen: Mutex::new(Vec::new()) }
}

fn destination(isolated: &Isolated) -> PathBuf {
    isolated.sandbox().scratch().new_dir("a remote scan", None).unwrap().join("repo")
}

fn variable<'a>(invocation: &'a Invocation, name: &str) -> Option<&'a str> {
    invocation.env.get(&OsString::from(name)).and_then(|value| value.to_str())
}

fn header_for(token: &str) -> String {
    format!("Authorization: Basic {}", encode_base64(format!("x-access-token:{token}").as_bytes()))
}

#[test]
fn the_three_settings_come_in_order_after_the_numbered_settings_already_held() {
    let token = fake_token();
    let settings = https_settings(HTTPS_URL, Some(&GithubToken::new(token.clone())));
    let mut env: BTreeMap<OsString, OsString> =
        [("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", "core.pager"), ("GIT_CONFIG_VALUE_0", "cat")].iter().map(|(k, v)| (k.into(), v.into())).collect();
    settings.append_to(&mut env);
    let read = |name: &str| env.get(&OsString::from(name)).and_then(|value| value.to_str()).unwrap().to_string();
    let header = format!("http.{HTTPS_URL}.extraHeader");
    assert_eq!(read("GIT_CONFIG_COUNT"), "4");
    assert_eq!((read("GIT_CONFIG_KEY_0"), read("GIT_CONFIG_VALUE_0")), ("core.pager".into(), "cat".into()));
    assert_eq!((read("GIT_CONFIG_KEY_1"), read("GIT_CONFIG_VALUE_1")), ("credential.helper".into(), String::new()));
    assert_eq!((read("GIT_CONFIG_KEY_2"), read("GIT_CONFIG_VALUE_2")), (header.clone(), String::new()));
    assert_eq!((read("GIT_CONFIG_KEY_3"), read("GIT_CONFIG_VALUE_3")), (header, header_for(&token)));
}

#[test]
fn the_clone_git_receives_carries_the_token_only_in_its_header_setting() {
    let isolated = Isolated::new("github-clone-token").unwrap();
    let token = fake_token();
    let runner = recording(&isolated, |_| true, &[("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", "http.extraHeader"), ("GIT_CONFIG_VALUE_0", "X-Operator: 1")]);
    let cloner = GithubCloner::new(&runner, Some(GithubToken::new(token.clone())));
    assert!(cloner.clone_into(SLUG, 50, &destination(&isolated)));
    let seen = runner.seen.lock().unwrap();
    let invocation = &seen[0].invocation;
    let arguments: Vec<String> = invocation.arguments().map(|word| word.to_string_lossy().into_owned()).collect();
    assert!(arguments.contains(&HTTPS_URL.to_string()), "{arguments:?}");
    let encoded = encode_base64(format!("x-access-token:{token}").as_bytes());
    assert!(!arguments.iter().any(|word| word.contains(&token) || word.contains(&encoded) || word.contains('@')));
    assert_eq!(variable(invocation, "GIT_CONFIG_COUNT"), Some("3"));
    assert_eq!(variable(invocation, "GIT_CONFIG_KEY_0"), Some("credential.helper"));
    assert_eq!(variable(invocation, "GIT_CONFIG_VALUE_2"), Some(header_for(&token).as_str()));
    let holding: Vec<&OsString> = invocation.env.iter().filter(|(_, value)| value.to_string_lossy().contains(&encoded)).map(|(key, _)| key).collect();
    assert_eq!(holding, vec![&OsString::from("GIT_CONFIG_VALUE_2")]);
    assert!(!invocation.env.values().any(|value| value.to_string_lossy().contains(&token)));
}

#[test]
fn with_no_token_the_clone_empties_the_helpers_and_sends_no_header() {
    let isolated = Isolated::new("github-clone-anonymous").unwrap();
    let runner = recording(&isolated, |_| true, &[]);
    assert!(GithubCloner::new(&runner, None).clone_into(SLUG, 50, &destination(&isolated)));
    let seen = runner.seen.lock().unwrap();
    let invocation = &seen[0].invocation;
    assert_eq!(variable(invocation, "GIT_CONFIG_COUNT"), Some("1"));
    assert_eq!((variable(invocation, "GIT_CONFIG_KEY_0"), variable(invocation, "GIT_CONFIG_VALUE_0")), (Some("credential.helper"), Some("")));
    assert!(!invocation.env.iter().any(|(key, value)| key.to_string_lossy().contains("KEY_1") || value.to_string_lossy().contains("Authorization")));
}

#[test]
fn no_printed_form_holds_the_token_or_its_header() {
    let isolated = Isolated::new("github-clone-printed").unwrap();
    let token = fake_token();
    let encoded = encode_base64(format!("x-access-token:{token}").as_bytes());
    let runner = recording(&isolated, |_| false, &[]);
    let cloner = GithubCloner::new(&runner, Some(GithubToken::new(token.clone())));
    assert!(!cloner.clone_into(SLUG, 50, &destination(&isolated)));
    let settings = https_settings(HTTPS_URL, Some(&GithubToken::new(token.clone())));
    let mut printed = vec![format!("{cloner:?}"), format!("{settings:?}"), format!("{:?}", GithubToken::new(token.clone()))];
    for seen in runner.seen.lock().unwrap().iter() {
        printed.push(seen.shown.clone());
        printed.push(format!("{:?}", seen.invocation));
    }
    let refused = prepare(&Request { saw_settings: Some(&settings), ..Request::new(None, REV_PARSE_REVISION.with(&["HEAD"])) }, None, &runner.folders, &runner.inherited);
    printed.push(format!("{refused:?}"));
    for text in &printed {
        assert!(!text.contains(&token) && !text.contains(&encoded), "{text}");
    }
    assert!(printed[3].contains("extraHeader"), "{}", printed[3]);
}
