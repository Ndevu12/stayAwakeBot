//! Finds the credentials a container's `env` writes out in the manifest, where `valueFrom` with a
//! `secretKeyRef` would read them from a Secret.

use saw_utils::data_value::Value;

use crate::matchers::credential_names::{CredentialNames, is_written_out};
use crate::matchers::kubernetes::workloads::Container;
use crate::matchers::weakness::{clipped, weakness_finding};
use crate::matchers::{FilePath, MatchedFinding, MatcherError};
use crate::signatures::Signature;

/// Finds each credential-named `env` entry of a container whose `value` is written out.
pub fn credential_findings(signature: &Signature, path: &FilePath, container: &Container, line: Option<u64>) -> Result<Vec<MatchedFinding>, MatcherError> {
    let names = CredentialNames::listed_by(signature);
    let entries: Vec<Value> = container.body.get("env").and_then(|env| env.as_list().map(|items| items.iter().collect())).unwrap_or_default();
    let mut found = Vec::new();
    for entry in &entries {
        let Some(name) = entry.get("name").and_then(|name| name.as_text_replacing_surrogates()) else { continue };
        let Some(value) = entry.get("value").and_then(|value| value.as_text_replacing_surrogates()) else { continue };
        if !names.names_a_credential(&name) || !is_written_out(&value)? {
            continue;
        }
        let evidence = format!("{}: env {} is written out in the manifest instead of coming from a Secret", container.shown, clipped(&name));
        found.push(weakness_finding(signature, path, evidence, line));
    }
    Ok(found)
}
