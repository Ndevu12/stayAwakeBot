//! Reads one repository's push log as GitHub's repository activity list gives it.

use serde::Deserialize;

/// One entry of GitHub's repository activity list.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LoggedPush {
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default)]
    pub after: Option<String>,
    #[serde(rename = "ref", default)]
    pub reference: Option<String>,
    pub timestamp: String,
    pub activity_type: String,
    #[serde(default)]
    pub actor: Option<LoggedActor>,
}

/// The account a logged push names.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LoggedActor {
    #[serde(default)]
    pub login: Option<String>,
}

impl LoggedPush {
    /// Give the login of the account that pushed, if the log names one.
    pub fn actor_login(&self) -> Option<String> {
        self.actor.as_ref().and_then(|actor| actor.login.clone())
    }
}

/// Read a push log's text, or say why it is not one.
pub fn read_push_log(text: &str) -> Result<Vec<LoggedPush>, String> {
    serde_json::from_str(text).map_err(|error| format!("not a push log: {error}"))
}
