//! The author line a commit records: read as written, what git is given for it, and putting it into another commit.

use saw_platform::os_text::os_string_of_text;
use saw_utils::encodings::surrogate_escape::decoded;

use crate::commit_identity::CommitIdentity;

const AUTHOR: &[u8] = b"author ";

/// One commit's author line, its header name left out, with its fields.
pub struct RecordedAuthor<'a> {
    line: &'a [u8],
    name: &'a [u8],
    email: &'a [u8],
    date: &'a [u8],
}

impl<'a> RecordedAuthor<'a> {
    /// Read the author a commit's headers name, None when the line cannot be read.
    pub fn of(headers: &'a [u8]) -> Option<RecordedAuthor<'a>> {
        let line = &headers.split(|byte| *byte == b'\n').find(|line| line.starts_with(AUTHOR))?[AUTHOR.len()..];
        let open_at = line.windows(2).rposition(|pair| pair == b" <")?;
        let close_at = open_at + 1 + line[open_at + 1..].iter().position(|byte| *byte == b'>')?;
        Some(RecordedAuthor { line, name: &line[..open_at], email: &line[open_at + 2..close_at], date: line[close_at + 1..].trim_ascii() })
    }

    /// Give every author field to git, a date git stored marked as one while its zone stays four digits long.
    pub fn given_to_git(&self) -> Option<CommitIdentity> {
        let text = |bytes: &[u8]| os_string_of_text(&decoded(bytes));
        let date = if stored_date(self.date).is_some_and(is_a_zone_git_writes_back) { [b"@", self.date].concat() } else { self.date.to_vec() };
        Some(vec![("GIT_AUTHOR_NAME", text(self.name)?), ("GIT_AUTHOR_EMAIL", text(self.email)?), ("GIT_AUTHOR_DATE", text(&date)?)])
    }

    /// Tell whether the line has the form git requires of an author in an object it checks.
    pub fn is_well_formed(&self) -> bool {
        let rejoined = [self.name, b" <", self.email, b"> ", self.date].concat();
        let is_plain = |field: &[u8]| !field.iter().any(|byte| b"<>\0".contains(byte));
        rejoined == self.line && is_plain(self.name) && is_plain(self.email) && stored_date(self.date).is_some_and(is_a_date_git_accepts)
    }

    /// Put this line in the place of the author a commit names, None when it names none.
    pub fn put_into(&self, commit: &[u8]) -> Option<Vec<u8>> {
        let starts_at = commit.windows(AUTHOR.len() + 1).position(|bytes| bytes[0] == b'\n' && &bytes[1..] == AUTHOR)? + 1 + AUTHOR.len();
        let ends_at = starts_at + commit[starts_at..].iter().position(|byte| *byte == b'\n')?;
        Some([&commit[..starts_at], self.line, &commit[ends_at..]].concat())
    }
}

/// Read a date in the form git stores: its seconds and its zone.
fn stored_date(date: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = date.iter().position(|byte| *byte == b' ')?;
    let (seconds, zone) = (&date[..at], &date[at + 1..]);
    let digits = |bytes: &[u8]| !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit);
    (digits(seconds) && zone.len() == 5 && b"+-".contains(&zone[0]) && digits(&zone[1..])).then_some((seconds, zone))
}

/// Tell whether git writes a stored date's zone in four digits: one under a hundred hours, its minutes past sixty carried.
fn is_a_zone_git_writes_back((_, zone): (&[u8], &[u8])) -> bool {
    !(zone[1..].starts_with(b"99") && zone[3] >= b'6')
}

/// Tell whether git accepts a stored date's seconds: no zero in front, and no more than a time can hold.
fn is_a_date_git_accepts((seconds, _): (&[u8], &[u8])) -> bool {
    let counted = std::str::from_utf8(seconds).ok().and_then(|text| text.parse::<i64>().ok());
    counted.is_some() && (seconds.len() == 1 || seconds[0] != b'0')
}
