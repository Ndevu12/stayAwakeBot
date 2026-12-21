//! Proves that signing settings make a signature: an empty commit signed in a throwaway repository.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use saw_platform::sandbox::scratch::Scratch;

use crate::calls::{CAT_FILE_COMMIT_IN_A_COPY, COMMIT_SIGNING_PROBE, INIT_SIGNING_PROBE, REV_PARSE_HEAD_COMMIT_IN_A_COPY};
use crate::governed::text_of;
use crate::governed::succeeded;
use crate::write::commit_signing::refusing_to_prompt;
use crate::{Git, Request};

const PROBE_IDENTITY: [(&str, &str, [&str; 2]); 2] = [
    ("user.name", "saw signing probe", ["GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"]),
    ("user.email", "probe@stayawake.local", ["GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"]),
];
const IDENTITY_KEYS: [&str; 2] = ["user.name", "user.email"];
const NOT_CREATED: &str = "a probe repository could not be created";
const LONGEST_REASON: usize = 200;
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Make a throwaway signature with the signing settings `config`, giving why it could not be made,
/// None when it was.
pub fn first_probe_failure(git: &Git, scratch: &Scratch, config: &BTreeMap<String, String>) -> Option<String> {
    let Ok(probe) = scratch.new_dir("a signing probe", None) else { return Some(NOT_CREATED.into()) };
    let failure = signed_in(git, &probe, config);
    crate::disown(&probe);
    scratch.release_path(&probe);
    failure
}

/// Sign an empty commit in a repository made at `probe`, giving why it was not signed.
fn signed_in(git: &Git, probe: &Path, config: &BTreeMap<String, String>) -> Option<String> {
    if !succeeded(git, &limited(Request::new(None, INIT_SIGNING_PROBE.with_bytes(&[probe.as_os_str().as_encoded_bytes()])))) {
        return Some(NOT_CREATED.into());
    }
    crate::own(probe);
    let mut env = refusing_to_prompt(git.inherited.clone());
    for (key, fallback, variables) in PROBE_IDENTITY {
        let value = config.get(key).map_or(fallback, String::as_str);
        for variable in variables {
            env.entry(OsString::from(variable)).or_insert_with(|| value.into());
        }
    }
    let mut request = limited(Request::new(Some(probe), COMMIT_SIGNING_PROBE.call()));
    request.env = Some(&env);
    request.commit_signing = config.iter().filter(|(key, _)| !IDENTITY_KEYS.contains(&key.as_str())).flat_map(|(key, value)| ["-c".to_string(), format!("{key}={value}")]).collect();
    let Ok(done) = git.run(&request) else { return Some(format!("the signing attempt did not finish within {}s", PROBE_TIMEOUT.as_secs())) };
    if !done.succeeded() {
        return Some(first_line(&String::from_utf8_lossy(&done.stderr)).unwrap_or_else(|| "the signing attempt failed".into()));
    }
    if !has_signature_header(git, probe) {
        return Some("the probe commit was created but carried no signature".into());
    }
    None
}

/// Tell whether the probe's commit carries a signature header, its message aside.
fn has_signature_header(git: &Git, probe: &Path) -> bool {
    let head = text_of(git, &limited(Request::new(Some(probe), REV_PARSE_HEAD_COMMIT_IN_A_COPY.call())));
    let Some(raw) = git.run(&limited(Request::new(Some(probe), CAT_FILE_COMMIT_IN_A_COPY.with(&[&head])))).ok().filter(|done| done.succeeded()).map(|done| done.stdout) else { return false };
    let text = String::from_utf8_lossy(&raw);
    text.split("\n\n").next().unwrap_or_default().lines().any(|line| line.starts_with("gpgsig"))
}

/// Give a probe's request the time it is allowed.
fn limited(mut request: Request<'_>) -> Request<'_> {
    request.timeout = PROBE_TIMEOUT;
    request
}

/// Give the first line git wrote that is not blank, which names the cause.
fn first_line(text: &str) -> Option<String> {
    text.lines().map(str::trim).find(|line| !line.is_empty()).map(|line| line.chars().take(LONGEST_REASON).collect())
}
