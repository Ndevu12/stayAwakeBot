//! Gives the `-c` settings a commit saw makes for a repository signs with: whether the repository
//! asks for a signature, and the signer the operator configured.

use std::collections::BTreeMap;
use std::path::Path;

use super::{output_of, text_of};
use crate::calls::{CONFIG_COMMIT_SIGNING, CONFIG_GLOBAL_COMMIT_SIGNING, CONFIG_LIST_IN_A_REPOSITORY};
use crate::working_tree::operator_files::global_settings;
use crate::{Git, Request};

const SIGNING_SWITCH: &str = "commit.gpgsign";
const SIGNING_KEYS: [&str; 10] = [
    "user.name", "user.email", "user.signingkey", "gpg.format", "gpg.program", "gpg.openpgp.program", "gpg.x509.program", "gpg.ssh.program",
    "gpg.ssh.defaultkeycommand", "gpg.ssh.allowedsignersfile",
];
const SIGNER_PROGRAM_KEYS: [&str; 5] = ["gpg.program", "gpg.openpgp.program", "gpg.x509.program", "gpg.ssh.program", "gpg.ssh.defaultkeycommand"];
const LEFT_TO_THE_COMMIT: [&str; 3] = [SIGNING_SWITCH, "user.name", "user.email"];
const SIGNING_KEY: &str = "user.signingkey";

/// Tell whether a setting is one a commit signs with: the switch or a signing setting.
pub fn is_signing_setting(key: &str) -> bool {
    key == SIGNING_SWITCH || SIGNING_KEYS.contains(&key)
}

/// Give the `-c` settings a commit made for `repo` signs with: whether it asks for a signature, the
/// signing settings it sees, and the operator's own signer programs.
pub fn commit_signing(git: &Git, repo: &Path) -> Vec<String> {
    let settings = signing_settings(git, repo);
    let switch = settings.get(SIGNING_SWITCH).map_or("false", String::as_str);
    let mut given = vec!["-c".to_string(), format!("{SIGNING_SWITCH}={switch}")];
    for (key, value) in settings.iter().filter(|(key, _)| !LEFT_TO_THE_COMMIT.contains(&key.as_str())) {
        given.push("-c".to_string());
        given.push(format!("{key}={value}"));
    }
    given
}

/// Read the signing settings a commit in `repo` is made with, by key: each program from the
/// operator's own settings only, every other setting from the repository's or the operator's.
fn signing_settings(git: &Git, repo: &Path) -> BTreeMap<String, String> {
    let operator = global_settings(git, repo);
    let seen = listed_signing_settings(git, repo);
    let mut resolved = BTreeMap::new();
    for key in SIGNING_KEYS.iter().filter(|key| !SIGNER_PROGRAM_KEYS.contains(key)) {
        if let Some(value) = seen.get(*key).or_else(|| operator.get(*key)).filter(|value| !value.is_empty()) {
            resolved.insert(key.to_string(), value.clone());
        }
    }
    resolved.extend(signer_programs(&operator));
    let switch = text_of(git, &Request::new(Some(repo), CONFIG_COMMIT_SIGNING.call()));
    let switch = if switch.is_empty() { text_of(git, &Request::new(Some(repo), CONFIG_GLOBAL_COMMIT_SIGNING.call())) } else { switch };
    if !switch.is_empty() {
        resolved.insert(SIGNING_SWITCH.to_string(), switch);
    }
    if let Some(key) = resolved.get(SIGNING_KEY).filter(|key| !key.is_empty() && !Path::new(key.as_str()).is_absolute()) {
        if let Ok(whole) = std::fs::canonicalize(repo.join(key)) {
            resolved.insert(SIGNING_KEY.to_string(), whole.to_string_lossy().into_owned());
        }
    }
    resolved
}

/// List the signing settings a repository sees that have a value, the last of each.
fn listed_signing_settings(git: &Git, repo: &Path) -> BTreeMap<String, String> {
    let listed = output_of(git, &Request::new(Some(repo), CONFIG_LIST_IN_A_REPOSITORY.call())).unwrap_or_default();
    let mut found = BTreeMap::new();
    for entry in String::from_utf8_lossy(&listed).split('\0') {
        let (key, value) = entry.split_once('\n').unwrap_or((entry, ""));
        if SIGNING_KEYS.contains(&key) && !value.is_empty() {
            found.insert(key.to_string(), value.to_string());
        }
    }
    found
}

/// Give each program git may run while signing: the operator's own, else git's default. An empty
/// `gpg.ssh.defaultkeycommand` runs nothing.
fn signer_programs(operator: &BTreeMap<String, String>) -> [(String, String); 5] {
    let set = |key: &str| operator.get(key).filter(|value| !value.is_empty()).cloned();
    let openpgp = set("gpg.openpgp.program").or_else(|| set("gpg.program")).unwrap_or_else(|| "gpg".into());
    [
        ("gpg.program".into(), openpgp.clone()),
        ("gpg.openpgp.program".into(), openpgp),
        ("gpg.x509.program".into(), set("gpg.x509.program").unwrap_or_else(|| "gpgsm".into())),
        ("gpg.ssh.program".into(), set("gpg.ssh.program").unwrap_or_else(|| "ssh-keygen".into())),
        ("gpg.ssh.defaultkeycommand".into(), operator.get("gpg.ssh.defaultkeycommand").cloned().unwrap_or_default()),
    ]
}
