//! The kinds of value a registered git call takes, each checked by its kind.

use std::path::Path;

/// The settings files `git var` names.
pub const SCOPE_FILE_VARIABLES: &[&str] = &["GIT_CONFIG_SYSTEM", "GIT_CONFIG_GLOBAL"];
const GIT_PATH_NAMES: &[&str] = &["hooks", "config"];
const OBJECT_FORMATS: &[&str] = &["sha1", "sha256"];
const DIFF_FILTER_LETTERS: &str = "ACDMRTUXBacdmrtuxb*";
const SHORTEST_OBJECT_ID: usize = 4;
const LONGEST_OBJECT_ID: usize = 64;

/// One kind of value a call's slot takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// A revision, tree or object name.
    Revision,
    /// An object id in hex.
    ObjectId,
    /// A count in decimal digits.
    Count,
    /// Any text that is not empty.
    Text,
    /// A line and a file, as `-L` takes them.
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

    /// Tell whether a value is one of this kind.
    pub fn admits(self, value: &str) -> bool {
        if value.is_empty() || value.contains('\0') {
            return false;
        }
        match self {
            Slot::Revision | Slot::Pattern | Slot::Text => true,
            Slot::ObjectId => (SHORTEST_OBJECT_ID..=LONGEST_OBJECT_ID).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_hexdigit()),
            Slot::Count => value.bytes().all(|byte| byte.is_ascii_digit()),
            Slot::LineRange => is_line_range(value),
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

/// Tell whether a value is two line numbers and a file, as `<line>,<line>:<file>`.
fn is_line_range(value: &str) -> bool {
    let Some((lines, file)) = value.split_once(':') else { return false };
    let Some((start, end)) = lines.split_once(',') else { return false };
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    digits(start) && digits(end) && !file.is_empty()
}
