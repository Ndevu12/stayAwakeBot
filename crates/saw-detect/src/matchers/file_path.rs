//! A file's path in a scanned folder, every byte of its name kept.

use std::cmp::Ordering;

use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};

/// A file's path relative to the scanned folder, written with `/`, each byte that is not UTF-8 a
/// lone surrogate, and the text the matchers test with each lone surrogate as U+FFFD.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FilePath {
    exact: SurrogateText,
    shown: String,
}

impl FilePath {
    /// Name a file by its exact path, each byte that is not UTF-8 a lone surrogate.
    pub fn new(exact: SurrogateText) -> FilePath {
        let shown = exact.with_surrogates_replaced();
        FilePath { exact, shown }
    }

    /// Name a file by a path that is text.
    pub fn of_text(path: impl Into<String>) -> FilePath {
        let shown = path.into();
        FilePath { exact: SurrogateText::Text(shown.clone()), shown }
    }

    /// The exact path, every byte of each name kept.
    pub fn exact(&self) -> &SurrogateText {
        &self.exact
    }

    /// The text the matchers test, each lone surrogate written as U+FFFD.
    pub fn shown(&self) -> &str {
        &self.shown
    }

    /// Write the path followed by the given text, every byte of the path kept.
    pub fn exact_followed_by(&self, rest: &str) -> SurrogateText {
        let mut written = SurrogateTextBuilder::with_capacity(self.shown.len() + rest.len());
        written.push_view(self.exact.view());
        written.push_str(rest);
        written.finish()
    }

    /// Name a file of the given name in the same folder, every byte of the folder's name kept.
    pub fn beside(&self, name: &str) -> FilePath {
        let mut points = self.exact.code_points();
        let folder_end = points.iter().rposition(|point| *point == u32::from('/')).map_or(0, |slash| slash + 1);
        points.truncate(folder_end);
        points.extend(name.chars().map(u32::from));
        FilePath::new(SurrogateText::from_code_points(points))
    }
}

impl PartialOrd for FilePath {
    fn partial_cmp(&self, other: &FilePath) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Paths sort by code point.
impl Ord for FilePath {
    fn cmp(&self, other: &FilePath) -> Ordering {
        self.exact.view().points().cmp(other.exact.view().points())
    }
}
