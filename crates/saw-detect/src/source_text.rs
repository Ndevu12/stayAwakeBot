//! Measures and tidies source text as main's source scan does: its Shannon entropy, the `data:` URIs
//! it embeds, and the seams of a string split into quoted chunks.

use std::collections::HashMap;
use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError};

static DATA_URI: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::ignoring_case(r"data:[\w.+-]+/[\w.+-]+;base64,[A-Za-z0-9+/]+={0,2}"));
static CONCAT_SEAM: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r#"['\"]\s*[,+]\s*['\"]"#));

/// Measure the Shannon entropy of a text, in bits per character, as main's Python 3.12 and later
/// measures it: each character's share summed in the order the characters first appear, with
/// Neumaier's compensation as `sum` adds floats there. Python 3.11's plain sum can differ in the
/// last bit. Takes the text. Returns the entropy, 0 for an empty text.
pub fn shannon(text: &str) -> f64 {
    shannon_of_points(text.chars().map(u32::from))
}

/// Measure the Shannon entropy of a run of code points, lone surrogates among them, as `shannon`
/// measures text. Takes the code points. Returns the entropy, 0 for none.
pub fn shannon_of_points(points: impl Iterator<Item = u32>) -> f64 {
    let mut first_seen: Vec<u32> = Vec::new();
    let mut counts: HashMap<u32, usize> = HashMap::new();
    let mut total = 0usize;
    for ch in points {
        total += 1;
        let count = counts.entry(ch).or_insert(0);
        if *count == 0 {
            first_seen.push(ch);
        }
        *count += 1;
    }
    if total == 0 {
        return 0.0;
    }
    let mut terms = first_seen.iter().map(|ch| {
        let share = counts[ch] as f64 / total as f64;
        share * share.log2()
    });
    let mut sum = terms.next().unwrap_or(0.0);
    let mut compensation = 0.0f64;
    for term in terms {
        let next = sum + term;
        compensation += if sum.abs() >= term.abs() { (sum - next) + term } else { (term - next) + sum };
        sum = next;
    }
    if compensation != 0.0 && compensation.is_finite() {
        sum += compensation;
    }
    -sum
}

/// Remove every base64 `data:` URI from a text. Takes the text. Returns it without them, or why the
/// search stopped.
pub fn without_data_uris(text: &str) -> Result<String, PatternError> {
    DATA_URI.as_ref().map_err(Clone::clone)?.replace_all(text, &mut |_| String::new())
}

/// Rejoin a string split into quoted chunks, `"aaa" + "bbb"` or `["aaa","bbb"]`, by removing each
/// quote, separator and quote seam. Takes the text. Returns it rejoined, or why the search stopped.
pub fn dechunked(text: &str) -> Result<String, PatternError> {
    CONCAT_SEAM.as_ref().map_err(Clone::clone)?.replace_all(text, &mut |_| String::new())
}
