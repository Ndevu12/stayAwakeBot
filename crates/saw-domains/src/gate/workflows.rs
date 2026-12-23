//! A repository's workflows as they were read, with the files that could not be.

use std::collections::BTreeMap;

use saw_model::gate::UnreadFile;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::yaml;

/// Each workflow's text by its path, and the workflows that could not be read.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Workflows {
    pub texts: BTreeMap<SurrogateText, String>,
    pub unread: Vec<UnreadFile>,
}

impl Workflows {
    /// Name the workflows whose YAML could not be read.
    pub fn not_parsed(&self) -> Vec<SurrogateText> {
        self.texts.iter().filter(|(_, text)| yaml::load(text).is_err()).map(|(path, _)| path.clone()).collect()
    }
}
