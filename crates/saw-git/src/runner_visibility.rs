//! Keeps the git runner that takes raw arguments inside saw-git: every other crate asks git through
//! a named operation. saw-git's own tests and probes turn on `raw-runner-for-tests` to reach it.

/// Make an item crate-private, or public under the `raw-runner-for-tests` feature. Takes a function
/// or a struct with its attributes.
macro_rules! runner_visibility {
    ($(#[$meta:meta])* fn $($rest:tt)*) => {
        #[cfg(feature = "raw-runner-for-tests")]
        $(#[$meta])* pub fn $($rest)*
        #[cfg(not(feature = "raw-runner-for-tests"))]
        $(#[$meta])* pub(crate) fn $($rest)*
    };
    ($(#[$meta:meta])* struct $($rest:tt)*) => {
        #[cfg(feature = "raw-runner-for-tests")]
        $(#[$meta])* pub struct $($rest)*
        #[cfg(not(feature = "raw-runner-for-tests"))]
        $(#[$meta])* pub(crate) struct $($rest)*
    };
}
