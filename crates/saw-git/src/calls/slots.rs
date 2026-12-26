//! The kinds of value a registered git call takes, each checked by its kind.

use std::path::{Component, Path};

use saw_platform::network::github::slug::is_repository_slug;
use saw_platform::sandbox::scratch::ROOT_PREFIX;

/// The settings files `git var` names.
pub const SCOPE_FILE_VARIABLES: &[&str] = &["GIT_CONFIG_SYSTEM", "GIT_CONFIG_GLOBAL"];
const GIT_PATH_NAMES: &[&str] = &["hooks", "config", "index"];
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
    /// A file's path in a repository, the bytes git stores.
    StoredPath,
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
    /// A GitHub repository's address, `https://github.com/<owner>/<name>.git` or
    /// `git@github.com:<owner>/<name>.git`, its owner and name a valid slug on one line.
    GithubRepository,
    /// A whole path below a saw run folder, a folder named `saw-run-…`, with no `.` or `..` part.
    RunFolderPath,
}

impl Slot {
    /// Name the kind of value.
    pub fn name(self) -> &'static str {
        match self {
            Slot::Revision => "a revision",
            Slot::ObjectId => "an object id",
            Slot::Count => "a count",
            Slot::Text => "a text",
            Slot::StoredPath => "a stored path",
            Slot::LineRange => "a line range",
            Slot::Pattern => "a setting pattern",
            Slot::RefPattern => "a ref pattern",
            Slot::SettingName => "a setting name",
            Slot::AbsolutePath => "a whole path",
            Slot::DiffFilter => "a diff filter",
            Slot::GitPathName => "a git path name",
            Slot::ScopeFileVariable => "a settings file variable",
            Slot::ObjectFormat => "an object format",
            Slot::GithubRepository => "a GitHub repository address",
            Slot::RunFolderPath => "a whole path inside a saw run folder",
        }
    }

    /// Tell whether a value is one of this kind. Only a line range and a stored path may hold bytes that are not UTF-8.
    pub fn admits(self, value: &[u8]) -> bool {
        if value.is_empty() || value.contains(&0) {
            return false;
        }
        if self == Slot::LineRange {
            return is_one_line_of_a_file(value);
        }
        if self == Slot::StoredPath {
            return true;
        }
        std::str::from_utf8(value).is_ok_and(|text| self.admits_text(text))
    }

    fn admits_text(self, value: &str) -> bool {
        match self {
            Slot::Revision | Slot::Pattern | Slot::Text | Slot::StoredPath => true,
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
            Slot::GithubRepository => is_github_repository(value),
            Slot::RunFolderPath => is_inside_a_run_folder(Path::new(value)),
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

/// The forms a GitHub repository's address takes, before its slug and the `.git` after it.
const GITHUB_ADDRESS_PREFIXES: [&str; 2] = ["https://github.com/", "git@github.com:"];

/// Tell whether a value is a GitHub repository's address in one of saw's forms, its slug on one
/// line.
fn is_github_repository(value: &str) -> bool {
    let slug = GITHUB_ADDRESS_PREFIXES.iter().find_map(|prefix| value.strip_prefix(prefix)).and_then(|rest| rest.strip_suffix(".git"));
    slug.is_some_and(|slug| !slug.contains('\n') && is_repository_slug(slug))
}

/// Tell whether a path is whole, below a saw run folder, and free of `.` and `..` parts.
fn is_inside_a_run_folder(path: &Path) -> bool {
    let parts: Vec<Component<'_>> = path.components().collect();
    let below_a_run_folder = parts.iter().rev().skip(1).any(|part| matches!(part, Component::Normal(name) if name.to_string_lossy().starts_with(ROOT_PREFIX)));
    path.is_absolute() && below_a_run_folder && !parts.iter().any(|part| matches!(part, Component::CurDir | Component::ParentDir))
}
