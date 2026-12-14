//! The shapes of what a dating asks git and what git answers.

use saw_model::finding::WentIn;
use saw_utils::encodings::surrogate_text::SurrogateText;

const TEXT_AT_MOST: usize = 2000;

/// Tell whether a text is a full commit or object id. Takes the text. Returns the answer.
pub(super) fn is_object_id(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Read git's answer of a commit and its date. Takes the answer and how saw knows. Returns when it
/// went in, or None for an answer of another shape.
pub(super) fn parsed(said: Option<&str>, how: &str) -> Option<WentIn> {
    let said = said.unwrap_or_default().trim();
    let (commit, date) = said.split_once(' ')?;
    let digits = |part: &str, count: usize| part.len() == count && part.bytes().all(|byte| byte.is_ascii_digit());
    let mut parts = date.split('-');
    let is_date = matches!((parts.next(), parts.next(), parts.next(), parts.next()), (Some(year), Some(month), Some(day), None)
        if digits(year, 4) && digits(month, 2) && digits(day, 2));
    (is_object_id(commit) && is_date).then(|| WentIn { commit: commit.to_string(), date: date.to_string(), how: how.to_string() })
}

/// Tell whether a path is a plain relative one git can be asked about: no control characters,
/// nothing git's argument checks refuse, and nothing inside a `.git` folder. Takes the path.
/// Returns the answer.
pub(super) fn is_plain(path: &SurrogateText) -> bool {
    let path = path.view();
    let starts = |wanted: char| path.points().next() == Some(u32::from(wanted));
    !path.is_empty()
        && !starts('/')
        && !starts('-')
        && !path.points().any(|point| point < 32 || point == 0x7f)
        && path.split_once_text("%(").is_none()
        && path.split_where(|point| point == u32::from('/')).into_iter().all(|part| !part.is_one_of(&["", ".", ".."]) && !names_git_folder(part))
}

/// Tell whether a path part names a `.git` folder on some system, each lone surrogate a character
/// that is none of these names. Takes the part. Returns the answer.
fn names_git_folder(part: saw_utils::encodings::surrogate_text::SurrogateStr<'_>) -> bool {
    let mut folded = part.casefold().code_points();
    while folded.last().is_some_and(|point| *point == u32::from('.') || *point == u32::from(' ')) {
        folded.pop();
    }
    SurrogateText::from_code_points(folded).view().is_one_of(&[".git", "git~1"])
}

/// Tell whether a matched text can be searched for in history: not empty, not too long, and nothing
/// git's argument checks refuse. Takes the text. Returns the answer.
pub(super) fn is_searchable(text: &str) -> bool {
    let length = text.chars().count();
    length > 0 && length <= TEXT_AT_MOST && !text.contains('\0') && !text.contains("%(")
}

/// Tell whether a text starts on a 1-based line of some bytes. Takes the bytes, the text and the
/// line. Returns the answer.
pub(super) fn starts_on_line(content: &[u8], wanted: &[u8], line: Option<u64>) -> bool {
    let Some(line) = line.filter(|line| *line >= 1) else { return false };
    let mut start = 0;
    for _ in 1..line {
        match find(content, b"\n", start) {
            Some(at) => start = at + 1,
            None => return false,
        }
    }
    let end = find(content, b"\n", start).unwrap_or(content.len());
    find(content, wanted, start).is_some_and(|found| found <= end)
}

/// Find bytes in bytes. Takes where to look, what to find and where to start. Returns where it
/// starts, or None.
pub(super) fn find(content: &[u8], wanted: &[u8], start: usize) -> Option<usize> {
    if start > content.len() {
        return None;
    }
    if wanted.is_empty() {
        return Some(start);
    }
    content[start..].windows(wanted.len()).position(|window| window == wanted).map(|at| at + start)
}
