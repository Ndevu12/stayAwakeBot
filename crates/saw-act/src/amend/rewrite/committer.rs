//! Who the rewritten commits are made by: the configured name with the account's private GitHub
//! address, and the signing key named by the configured identity when the address differs.

use saw_git::write::signing_decision::SigningStatus;
use serde_json::Value;

/// The domain of GitHub's private commit addresses.
const NOREPLY_DOMAIN: &str = "users.noreply.github.com";

/// Tell whether an email address is one of GitHub's private addresses.
pub fn keeps_the_address_private(email: &str) -> bool {
    email.trim().to_lowercase().ends_with(&format!("@{NOREPLY_DOMAIN}"))
}

/// A GitHub login: letters, digits and inner hyphens, at most 39 characters.
fn is_login(login: &str) -> bool {
    let bytes = login.as_bytes();
    !bytes.is_empty() && bytes.len() <= 39 && bytes.iter().all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-') && bytes[0] != b'-' && bytes[bytes.len() - 1] != b'-'
}

/// Write an account's id-based private address, None when it carries no usable id and login.
fn noreply_address(account: &Value) -> Option<String> {
    let id = account.get("id").filter(|id| !id.is_boolean())?.as_u64().filter(|id| *id > 0)?;
    let login = account.get("login")?.as_str().filter(|login| is_login(login))?;
    Some(format!("{id}+{login}@{NOREPLY_DOMAIN}"))
}

/// The configured name with the signed-in account's private address, or the configured identity when it already is one or the account cannot be read.
pub fn publishing_identity(configured: &(String, String), token: Option<&str>, account: &dyn Fn() -> Option<Value>) -> (String, String) {
    if keeps_the_address_private(&configured.1) || token.is_none_or(str::is_empty) {
        return configured.clone();
    }
    match account().as_ref().and_then(noreply_address) {
        Some(address) => (configured.0.clone(), address),
        None => configured.clone(),
    }
}

/// Name the signing key by the configured identity, for commits made under another address.
pub fn signer_pinned(status: SigningStatus, configured: &(String, String)) -> SigningStatus {
    let named = status.config.iter().any(|(key, value)| key == "user.signingkey" && !value.is_empty());
    if !status.available || named || status.signature_format == "ssh" {
        return status;
    }
    let mut config: Vec<(String, String)> = status.config.iter().filter(|(key, _)| key != "user.signingkey").cloned().collect();
    config.push(("user.signingkey".into(), format!("{} <{}>", configured.0, configured.1)));
    config.sort();
    SigningStatus { config, ..status }
}
