//! Why the obfuscation analysis of a file has no verdict.

use std::fmt;

use saw_utils::patterns::PatternError;

/// Why the analysis of a file stopped without a verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnalysisError {
    /// A pattern does not compile or ran past its step budget.
    Pattern(PatternError),
    /// An escape run decodes to a value past the last code point, the value named. Main raises a
    /// `ValueError` out of the analysis here.
    PastTheLastCodePoint(u32),
}

impl fmt::Display for AnalysisError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AnalysisError::Pattern(error) => write!(formatter, "{error}"),
            AnalysisError::PastTheLastCodePoint(value) => write!(formatter, "an escape run decodes to {value:#x}, past the last code point"),
        }
    }
}

impl From<PatternError> for AnalysisError {
    fn from(error: PatternError) -> AnalysisError {
        AnalysisError::Pattern(error)
    }
}
