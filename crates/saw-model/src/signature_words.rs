//! What a report says of each signature, read from the signatures by the engine: the words shown for
//! it, its own description, and whether its confirmed finding is code that runs on this machine.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

/// The words of each signature a report needs, by signature id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureWords {
    /// The words a person is shown for a signature's finding.
    #[serde(default)]
    pub shown_as: BTreeMap<String, String>,
    /// Each signature's own description.
    #[serde(default)]
    pub descriptions: BTreeMap<String, String>,
    /// The signatures whose confirmed finding is code that runs when its folder is opened,
    /// installed or built.
    #[serde(default)]
    pub runs_on_this_machine: BTreeSet<String>,
}
