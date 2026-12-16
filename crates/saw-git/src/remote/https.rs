//! Builds what an HTTPS clone of a GitHub repository runs with: its plain address, settings that empty
//! credential helpers and scope saw's token header to it, and variables that keep secrets unasked.

use saw_utils::encodings::base64::encode_base64;

use super::GithubToken;
use crate::saw_settings::SawSettings;

/// The variables an HTTPS clone runs with: no prompt, secrets left out of traces, no editor, and an
/// empty askpass that turns away `core.askPass` and `SSH_ASKPASS`.
pub const HTTPS_VARIABLES: [(&str, &str); 4] = [("GIT_TERMINAL_PROMPT", "0"), ("GIT_TRACE_REDACT", "1"), ("GIT_EDITOR", "true"), ("GIT_ASKPASS", "")];

/// The setting that names the credential helpers git asks.
const CREDENTIAL_HELPER: &str = "credential.helper";

/// The user name GitHub reads a token under.
const TOKEN_USER: &str = "x-access-token";

/// Write the HTTPS address of a repository slug, with no user part.
pub fn clone_url(slug: &str) -> String {
    format!("https://github.com/{slug}.git")
}

/// Build the settings an HTTPS clone of an address runs with: the operator's credential helpers
/// emptied and, with a token, every extra header scoped to the address reset before saw's own.
pub fn https_settings(clone_url: &str, token: Option<&GithubToken>) -> SawSettings {
    let mut entries = vec![(CREDENTIAL_HELPER.to_string(), String::new())];
    if let Some(token) = token {
        let header = format!("http.{clone_url}.extraHeader");
        let credential = encode_base64(format!("{TOKEN_USER}:{}", token.text()).as_bytes());
        entries.push((header.clone(), String::new()));
        entries.push((header, format!("Authorization: Basic {credential}")));
    }
    SawSettings::new(entries)
}
