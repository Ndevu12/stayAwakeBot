//! The matchers an examination runs, each built by the caller with what it needs.

use saw_detect::matchers::Matcher;

/// The matchers an examination runs.
pub struct MatcherSet {
    matchers: Vec<Box<dyn Matcher>>,
}

impl MatcherSet {
    /// Hold the matchers. Takes them. Returns the set.
    pub fn new(matchers: Vec<Box<dyn Matcher>>) -> MatcherSet {
        MatcherSet { matchers }
    }

    /// Find the matcher a signature names. Takes the name. Returns it, or None for a name no
    /// matcher in the set handles.
    pub fn get(&self, name: &str) -> Option<&dyn Matcher> {
        self.matchers.iter().find(|matcher| matcher.handles() == name).map(AsRef::as_ref)
    }
}
