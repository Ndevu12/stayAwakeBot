//! Writes the lines a sweep of several targets shows: the line each finished target leaves, and the
//! live region a terminal redraws.

use saw_ui::icons::SPINNER_FRAMES;
use saw_ui::palette::{LINK, status_colour};
use saw_ui::paint;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

/// The most characters of a target's name a line shows.
const NAME_LIMIT: usize = 200;
/// The most targets underway the region names.
const MOST_SHOWN_UNDERWAY: usize = 8;
/// The narrowest width a line is cut to.
const NARROWEST: usize = 8;
/// The words a tag is coloured by, in the order main's status palette looks for them.
const STATUS_WORDS: [&str; 5] = ["INFECTED", "SUSPECT", "ERROR", "RESIDUE", "clean"];

/// Write the line a finished target leaves: how many are done of how many, its tag, its name and the
/// detail, when there is one.
pub fn finished_line(done: usize, total: usize, tag: &str, name: &str, detail: &str) -> String {
    let shown = plain(&SurrogateText::from(name), NAME_LIMIT);
    let tail = if detail.is_empty() { String::new() } else { format!("  ({detail})") };
    format!("  [{done}/{total}] {tag}  {shown}{tail}")
}

/// Cut a line to a terminal's width, ending it with `…`.
pub fn fitted(line: &str, width: usize) -> String {
    let budget = width.saturating_sub(1).max(NARROWEST);
    if line.chars().count() <= budget {
        return line.to_string();
    }
    let kept: String = line.chars().take(budget - 1).collect();
    format!("{kept}\u{2026}")
}

/// Write a finished line for the board: cut to the width, its tag coloured when colour is on.
pub fn painted_finished_line(line: &str, tag: &str, width: usize, colour: bool) -> String {
    let fitted = fitted(line, width);
    if !colour {
        return fitted;
    }
    let tag_colour = STATUS_WORDS.iter().find(|word| tag.contains(*word)).and_then(|word| status_colour(word));
    fitted.replacen(tag, &paint(tag, tag_colour, colour), 1)
}

/// What the live region shows: the sweep's verb, its counts, the seconds it has run, the names of
/// the targets underway and the spinner's step.
pub struct Region<'r> {
    pub verb: &'r str,
    pub total: usize,
    pub done: usize,
    pub underway: &'r [String],
    pub seconds: u64,
    pub step: usize,
}

/// Write the live region's lines at a width, coloured when colour is on.
pub fn region_lines(region: &Region<'_>, width: usize, colour: bool) -> Vec<String> {
    let spin = SPINNER_FRAMES[region.step % SPINNER_FRAMES.len()];
    let header = fitted(
        &format!("{spin} {} {} repos \u{2014} {} done \u{b7} {} running \u{b7} {}s", region.verb, region.total, region.done, region.underway.len(), region.seconds),
        width,
    );
    let mut lines = vec![paint(&header, Some(LINK), colour)];
    for name in region.underway.iter().take(MOST_SHOWN_UNDERWAY) {
        lines.push(fitted(&format!("  {spin} {}\u{2026}", plain(&SurrogateText::from(name.as_str()), NAME_LIMIT)), width));
    }
    let hidden = region.underway.len().saturating_sub(MOST_SHOWN_UNDERWAY);
    if hidden > 0 {
        lines.push(format!("  \u{2026} +{hidden} more"));
    }
    lines
}
