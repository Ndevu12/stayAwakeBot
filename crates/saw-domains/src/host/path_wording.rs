//! Words finding text around paths, each path kept as main writes it, lone surrogates included.

use std::path::Path;

use saw_platform::files::path_text;
use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};

/// One piece of a finding's text.
pub enum Part<'a> {
    Text(&'a str),
    Path(&'a Path),
    Written(&'a SurrogateText),
}

/// Join pieces into one text. Takes the pieces. Returns the text.
pub fn worded(parts: &[Part<'_>]) -> SurrogateText {
    let mut text = SurrogateTextBuilder::default();
    for part in parts {
        match part {
            Part::Text(piece) => text.push_str(piece),
            Part::Path(path) => text.push_view(path_text(path).view()),
            Part::Written(piece) => text.push_view(piece.view()),
        }
    }
    text.finish()
}

/// Write paths in code point order, each once, joined by a separator. Takes the paths and the
/// separator. Returns the text.
pub fn sorted_paths<'p>(paths: impl IntoIterator<Item = &'p Path>, separator: &str) -> SurrogateText {
    let mut written: Vec<Vec<u32>> = paths.into_iter().map(|path| path_text(path).code_points()).collect();
    written.sort();
    written.dedup();
    let mut text = SurrogateTextBuilder::default();
    for (at, points) in written.into_iter().enumerate() {
        if at > 0 {
            text.push_str(separator);
        }
        text.push_view(SurrogateText::from_code_points(points).view());
    }
    text.finish()
}
