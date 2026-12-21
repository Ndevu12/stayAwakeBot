//! Decides whether a rewrite must sign and whether it can: the repository asks or the history it
//! replaces is signed, and a test signature proves the configured signer, else a key the operator has.

pub mod keys;
pub mod probe;

use std::collections::BTreeMap;
use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;

use crate::Git;
use crate::governed::signing::commit_signing;
use crate::write::commit_signing::{RewriteSigning, configured_identity};
use keys::{SigningKey, keys_you_have, public_key_of};
use probe::first_probe_failure;

/// Reads the public keys the operator's account lists as its signing keys.
pub type RegisteredSigningKeys<'a> = &'a dyn Fn() -> Vec<String>;

/// Whether a rewrite must sign and whether it can, why, the format it signs in and the settings that sign.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SigningStatus {
    pub required: bool,
    pub available: bool,
    pub reason: String,
    pub signature_format: String,
    pub config: Vec<(String, String)>,
}

impl SigningStatus {
    /// Tell whether a signature is owed and none can be made.
    pub fn signature_owed_but_unavailable(&self) -> bool {
        self.required && !self.available
    }

    /// Give the signing a rewrite commits with: signed with these settings exactly when it can be.
    pub fn rewrite_signing(&self) -> RewriteSigning {
        RewriteSigning { signs: self.available, settings: self.config.clone() }
    }
}

/// Decide whether a rewrite of `repo` signs, given whether the commits it replaces are signed and
/// a reader of the operator's registered signing keys.
pub fn signing_status(git: &Git, scratch: &Scratch, repo: &Path, history_is_signed: bool, registered_signing_keys: Option<RegisteredSigningKeys>) -> SigningStatus {
    let config = resolved_signing_config(git, repo);
    let signature_format = config.get("gpg.format").filter(|format| !format.is_empty()).cloned().unwrap_or_else(|| "openpgp".into());
    let status = |required, available, reason: String, signature_format: &str, config: &BTreeMap<String, String>| SigningStatus {
        required, available, reason, signature_format: signature_format.into(), config: config.clone().into_iter().collect(),
    };
    let asked = config.get("commit.gpgsign").is_some_and(|switch| switch == "true");
    if !(asked || history_is_signed) {
        let reason = "nothing here asks for a signature: commit.gpgsign is not true and the commits being replaced carry none";
        return status(false, false, reason.into(), &signature_format, &config);
    }
    let because = if asked { "commit.gpgsign is true" } else { "the commits being replaced are signed" };
    let Some(failure) = first_probe_failure(git, scratch, &config) else {
        return status(true, true, format!("a test {signature_format} signature was produced"), &signature_format, &config);
    };
    if let Some((key, settings)) = a_key_you_have(git, scratch, &config, registered_signing_keys) {
        return status(true, true, format!("a test ssh signature was produced with the key in {}", key.found_in), "ssh", &settings);
    }
    status(true, false, format!("{because} but no {signature_format} signature could be produced: {failure}"), &signature_format, &config)
}

/// Read the signing settings a commit in `repo` is made with, the committer's identity among them.
fn resolved_signing_config(git: &Git, repo: &Path) -> BTreeMap<String, String> {
    let given = commit_signing(git, repo);
    let mut config: BTreeMap<String, String> = given.chunks(2).filter_map(|pair| pair.get(1)?.split_once('=')).map(|(key, value)| (key.to_string(), value.to_string())).collect();
    let (name, email) = configured_identity(git, repo);
    for (key, value) in [("user.name", name), ("user.email", email)] {
        if !value.is_empty() {
            config.insert(key.into(), value);
        }
    }
    config
}

/// Find a key on this machine that the operator's account lists and that signs, with the settings
/// that sign with it.
fn a_key_you_have(git: &Git, scratch: &Scratch, config: &BTreeMap<String, String>, registered_signing_keys: Option<RegisteredSigningKeys>) -> Option<(SigningKey, BTreeMap<String, String>)> {
    let listed: Vec<String> = registered_signing_keys?().iter().filter_map(|key| public_key_of(key)).collect();
    if listed.is_empty() {
        return None;
    }
    for key in keys_you_have(&git.inherited) {
        if !listed.contains(&key.public_key) {
            continue;
        }
        let mut settings = config.clone();
        settings.insert("gpg.format".into(), "ssh".into());
        settings.insert("user.signingkey".into(), key.signing_key.clone());
        if first_probe_failure(git, scratch, &settings).is_none() {
            return Some((key, settings));
        }
    }
    None
}
