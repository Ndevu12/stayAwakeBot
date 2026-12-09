//! The Python exceptions main's readers raise, named for saw's own readers.

/// The Python exception main raises for an input, or the limit saw reads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PythonException {
    YAMLError,
    JSONDecodeError,
    UnicodeDecodeError,
    ValueError,
    KeyError,
    IndexError,
    AttributeError,
    OverflowError,
    TypeError,
    RecursionError,
    BeyondSawLimit,
}
