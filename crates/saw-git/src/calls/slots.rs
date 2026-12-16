//! The kinds of value a registered git call takes, each checked by its kind.

use std::path::Path;

/// The settings files `git var` names.
pub const SCOPE_FILE_VARIABLES: &[&str] = &["GIT_CONFIG_SYSTEM", "GIT_CONFIG_GLOBAL"];
const GIT_PATH_NAMES: &[&str] = &["hooks", "config"];
const OBJECT_FORMATS: &[&str] = &["sha1", "sha256"];
const DIFF_FILTER_LETTERS: &str = "ACDMRTUXBacdmrtuxb*";
const OBJECT_ID_LENGTHS: [usize; 2] = [40, 64];

/// One kind of value a call's slot takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// A revision, tree or object name.
    Revision,
    /// A whole object id in lowercase hex.
    ObjectId,
    /// A count in decimal digits.
    Count,
    /// Any text that is not empty.
    Text,
    /// One line of a file as `-L` takes it, `<line>,<line>:<file>`, the file the bytes git stores.
    LineRange,
    /// A pattern for setting names.
    Pattern,
    /// A pattern for ref names under `refs/`.
    RefPattern,
    /// A setting's name.
    SettingName,
    /// A folder or file named by its whole path.
    AbsolutePath,
    /// The letters `--diff-filter` takes.
    DiffFilter,
    /// What `git rev-parse --git-path` is asked for.
    GitPathName,
    /// A settings file variable `git var` names.
    ScopeFileVariable,
    /// A repository's object format.
    ObjectFormat,
}

impl Slot {
    /// Name the kind of value.
    pub fn name(self) -> &'static str {
        match self {
            Slot::Revision => "a revision",
            Slot::ObjectId => "an object id",
            Slot::Count => "a count",
            Slot::Text => "a text",
            Slot::LineRange => "a line range",
            Slot::Pattern => "a setting pattern",
            Slot::RefPattern => "a ref pattern",
            Slot::SettingName => "a setting name",
            Slot::AbsolutePath => "a whole path",
            Slot::DiffFilter => "a diff filter",
            Slot::GitPathName => "a git path name",
            Slot::ScopeFileVariable => "a settings file variable",
            Slot::ObjectFormat => "an object format",
        }
    }

    /// Tell whether a value is one of this kind. Only a line range may hold bytes that are not UTF-8.
    pub fn admits(self, value: &[u8]) -> bool {
        if value.is_empty() || value.contains(&0) {
            return false;
        }
        if self == Slot::LineRange {
            return is_one_line_of_a_file(value);
        }
        std::str::from_utf8(value).is_ok_and(|text| self.admits_text(text))
    }

    fn admits_text(self, value: &str) -> bool {
        match self {
            Slot::Revision | Slot::Pattern | Slot::Text => true,
            Slot::ObjectId => OBJECT_ID_LENGTHS.contains(&value.len()) && value.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
            Slot::Count => value.bytes().all(|byte| byte.is_ascii_digit()),
            Slot::LineRange => is_one_line_of_a_file(value.as_bytes()),
            Slot::RefPattern => value.starts_with("refs/"),
            Slot::SettingName => value.contains('.') && !value.contains(['=', '\n']),
            Slot::AbsolutePath => Path::new(value).is_absolute(),
            Slot::DiffFilter => value.chars().all(|letter| DIFF_FILTER_LETTERS.contains(letter)),
            Slot::GitPathName => GIT_PATH_NAMES.contains(&value),
            Slot::ScopeFileVariable => SCOPE_FILE_VARIABLES.contains(&value),
            Slot::ObjectFormat => OBJECT_FORMATS.contains(&value),
        }
    }
}

/// Tell whether a value names one line of a file, `<line>,<line>:<file>`, the line counted from 1.
fn is_one_line_of_a_file(value: &[u8]) -> bool {
    let Some(colon) = value.iter().position(|byte| *byte == b':') else { return false };
    let (lines, file) = (&value[..colon], &value[colon + 1..]);
    let Some(comma) = lines.iter().position(|byte| *byte == b',') else { return false };
    let (start, end) = (&lines[..comma], &lines[comma + 1..]);
    let line = !start.is_empty() && start.iter().all(u8::is_ascii_digit) && start.iter().any(|digit| *digit != b'0');
    line && start == end && !file.is_empty()
}
