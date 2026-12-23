//! Names why a dependency audit stopped, in the terms every matcher reports: the exception main
//! raises, a file main's reader raises on, or a pattern search that stopped.

use saw_utils::patterns::PatternError;

use crate::dependencies::advisories::Raised;
use crate::dependencies::remediation::ReferenceError;
use crate::dependencies::resolvers::{LockfileError, ResolveError};
use crate::dependencies::versions::VersionError;
use crate::matchers::{FileError, MatcherError};

/// Report an exception main raises out of the scan. Takes it. Returns the matcher's error.
pub fn from_raised(error: Raised) -> MatcherError {
    MatcherError::Unscannable(error.to_string())
}

/// Report a pattern search that stopped. Takes it. Returns the matcher's error.
pub fn from_pattern(error: PatternError) -> MatcherError {
    MatcherError::Pattern(error)
}

/// Report why a version could not be ordered or the database not loaded. Takes it. Returns the
/// matcher's error.
pub fn from_version(error: VersionError) -> MatcherError {
    match error {
        VersionError::Raised(error) => from_raised(error),
        VersionError::Pattern(error) => from_pattern(error),
    }
}

/// Report why an advisory's link could not be built. Takes it. Returns the matcher's error.
pub fn from_reference(error: ReferenceError) -> MatcherError {
    match error {
        ReferenceError::Raised(error) => from_raised(error),
        ReferenceError::Pattern(error) => from_pattern(error),
    }
}

/// Report the error main raises reading a lockfile. Takes it. Returns the matcher's error, naming
/// the file.
pub fn from_lockfile(error: ResolveError) -> MatcherError {
    let ResolveError { path, error } = error;
    match error {
        LockfileError::Json(error) => MatcherError::Unreadable { path, error: FileError::Json(error) },
        LockfileError::Yaml(error) => MatcherError::Unreadable { path, error: FileError::Yaml(error) },
        LockfileError::Pattern(error) => from_pattern(error),
        error @ (LockfileError::NotParsed | LockfileError::Toml(_) | LockfileError::NotIterable(_)) => MatcherError::Unscannable(format!("{}: {error}", path.shown())),
    }
}
