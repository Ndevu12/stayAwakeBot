//! What a manifest says of the packages it asks for: those it gives no exact version, and its own name.

use saw_utils::encodings::surrogate_text::SurrogateText;

/// What one manifest declares.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Declared {
    /// The name other manifests of the project ask for it by.
    pub own_name: Option<SurrogateText>,
    /// The packages it asks for without an exact version, None when its format is not read.
    pub without_version: Option<Vec<SurrogateText>>,
}

impl Declared {
    /// Say that a manifest asks for these packages without an exact version.
    pub fn packages(without_version: Vec<SurrogateText>) -> Declared {
        Declared { own_name: None, without_version: Some(without_version) }
    }
}
