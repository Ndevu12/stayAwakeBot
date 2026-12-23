//! Reads a lockfile whole, and names the error main raises on one.

use std::fmt;

use saw_utils::json::reading::JsonError;
use saw_utils::patterns::PatternError;
use saw_utils::toml::TomlError;
use saw_utils::yaml::YamlError;

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::dependencies::purl::{Purl, ResolvedDependency};
use crate::matchers::{FilePath, Target};

/// A package name and the version a file pins it to.
pub type Pinned = (SurrogateText, SurrogateText);

/// A reader of one kind of manifest or lockfile: takes its text, returns what it pins.
pub type LockfileReader = fn(&str) -> Result<Vec<Pinned>, LockfileError>;

/// The most bytes of a lockfile that are read.
pub const MAX_LOCKFILE_BYTES: usize = 32_000_000;

/// Read a manifest or lockfile whole, past the scan's size limit, as UTF-8 with each bad byte
/// written as U+FFFD. Takes the folder and the file's path. Returns the text, empty when the file
/// was not read.
pub fn read_whole(target: &dyn Target, path: &FilePath) -> String {
    match target.read_bytes(path, Some(MAX_LOCKFILE_BYTES)) {
        Some(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        None => target.read_text(path).unwrap_or_default(),
    }
}

/// Why a lockfile's packages were not read. Only `NotParsed` lets the scan go on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockfileError {
    /// The text is not a lockfile of its kind.
    NotParsed,
    /// Python's `json` raised past main's JSON-with-comments handling.
    Json(JsonError),
    /// PyYAML raised an error that is not a `yaml.YAMLError`.
    Yaml(YamlError),
    /// tomllib raised an exception main does not catch.
    Toml(TomlError),
    /// Main iterated a value that cannot be iterated, named by its Python type.
    NotIterable(&'static str),
    /// A pattern search ran past its step budget.
    Pattern(PatternError),
}

impl fmt::Display for LockfileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LockfileError::NotParsed => formatter.write_str("not a lockfile"),
            LockfileError::Json(error) => error.fmt(formatter),
            LockfileError::Yaml(error) => error.fmt(formatter),
            LockfileError::Toml(error) => error.fmt(formatter),
            LockfileError::NotIterable(type_name) => write!(formatter, "'{type_name}' object is not iterable"),
            LockfileError::Pattern(error) => error.fmt(formatter),
        }
    }
}

/// A lockfile error and the path of the file that raised it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveError {
    pub path: FilePath,
    pub error: LockfileError,
}

impl ResolveError {
    /// Name a file's error. Takes the path and anything that converts into a lockfile error.
    /// Returns the error.
    pub fn at(path: &FilePath, error: impl Into<LockfileError>) -> ResolveError {
        ResolveError { path: path.clone(), error: error.into() }
    }
}

impl fmt::Display for ResolveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.path.shown(), self.error)
    }
}

impl std::error::Error for ResolveError {}

impl From<JsonError> for LockfileError {
    fn from(error: JsonError) -> LockfileError {
        LockfileError::Json(error)
    }
}

impl From<YamlError> for LockfileError {
    fn from(error: YamlError) -> LockfileError {
        LockfileError::Yaml(error)
    }
}

impl From<PatternError> for LockfileError {
    fn from(error: PatternError) -> LockfileError {
        LockfileError::Pattern(error)
    }
}

/// What a folder's manifests and lockfiles pin, in file order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolved {
    /// Each package with the file that pins it.
    pub dependencies: Vec<ResolvedDependency>,
    /// The lockfiles whose text did not parse.
    pub not_parsed: Vec<FilePath>,
}

/// Read every file of a folder that `reader_for` chooses a reader for, given its path and name.
pub fn read_each(
    target: &dyn Target,
    ecosystem: &str,
    reader_for: &dyn Fn(&str, &str) -> Option<LockfileReader>,
) -> Result<Resolved, ResolveError> {
    let mut found = Resolved::default();
    for path in target.files() {
        let base = path.shown().rsplit('/').next().unwrap_or_default();
        let Some(reader) = reader_for(path.shown(), base) else { continue };
        let pinned = match reader(&read_whole(target, &path)) {
            Ok(pinned) => pinned,
            Err(LockfileError::NotParsed) => {
                found.not_parsed.push(path);
                continue;
            }
            Err(error) => return Err(ResolveError::at(&path, error)),
        };
        found.dependencies.extend(pinned.into_iter().map(|(name, version)| ResolvedDependency { purl: Purl::new(ecosystem, name, version), source_path: path.clone() }));
    }
    Ok(found)
}

/// List what iterating `value or []` yields that may be a mapping, as main walks a lockfile's
/// lists. Takes the value, absent counted as empty. Returns a list's items, nothing for an empty
/// value, a mapping, text or a set, or the TypeError main raises iterating a number or a date.
pub fn listed_items(value: Option<Value>) -> Result<Vec<Value>, LockfileError> {
    let Some(value) = value.filter(Value::is_truthy) else { return Ok(Vec::new()) };
    match value {
        Value::List(items) => Ok(items.iter().collect()),
        Value::Bool(_) => Err(LockfileError::NotIterable("bool")),
        Value::Integer(_) | Value::UnboundedInteger(_) => Err(LockfileError::NotIterable("int")),
        Value::Float(_) => Err(LockfileError::NotIterable("float")),
        Value::Date(_) => Err(LockfileError::NotIterable("datetime.date")),
        Value::DateTime(_) => Err(LockfileError::NotIterable("datetime.datetime")),
        Value::Time(_) => Err(LockfileError::NotIterable("datetime.time")),
        _ => Ok(Vec::new()),
    }
}

/// Read a value as a Python `str`. Takes the value. Returns its text, or None for another type.
pub fn text_of(value: Option<&Value>) -> Option<SurrogateText> {
    value?.to_surrogate_text()
}
