//! The GitHub sign-in saw found, and what is known about what it may do.

use std::collections::BTreeSet;

use super::capabilities::Capability;

/// The sign-in saw found: whether there is one, where it came from, its kind and account, whether
/// GitHub accepts it, and its capabilities and classic scopes when known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub signed_in: bool,
    pub source: Option<String>,
    pub kind: &'static str,
    pub actor: Option<String>,
    pub capabilities: Option<BTreeSet<Capability>>,
    pub scopes: Option<BTreeSet<String>>,
    pub live: bool,
    pub detail: String,
}

impl Session {
    /// Build the session for a machine with no GitHub sign-in.
    pub fn signed_out() -> Session {
        Session {
            signed_in: false,
            source: None,
            kind: "none",
            actor: None,
            capabilities: None,
            scopes: None,
            live: false,
            detail: "no GitHub credential".to_string(),
        }
    }
}
