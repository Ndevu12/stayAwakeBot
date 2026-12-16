//! Why a pass over controls saw places stopped before it finished.

use std::fmt;

use saw_utils::patterns::PatternError;

/// Why a pass over controls saw places stopped before it finished.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassStopped(pub String);

impl fmt::Display for PassStopped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl From<PatternError> for PassStopped {
    fn from(error: PatternError) -> Self {
        PassStopped(error.to_string())
    }
}
