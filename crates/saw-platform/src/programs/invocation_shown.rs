//! Writes an invocation's Debug form with the environment's values hidden: a variable can hold a
//! token or a header that carries one.

use std::fmt;

use super::Invocation;

/// What a hidden value is written as.
pub const HIDDEN: &str = "<hidden>";

impl fmt::Debug for Invocation {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let variables: Vec<String> = self.env.keys().map(|name| format!("{}={HIDDEN}", name.to_string_lossy())).collect();
        out.debug_struct("Invocation")
            .field("program", &self.program)
            .field("leading_args", &self.leading_args)
            .field("args", &self.args)
            .field("paths", &self.paths)
            .field("env", &variables)
            .field("cwd", &self.cwd)
            .field("stdin", &self.stdin.as_ref().map(Vec::len))
            .field("timeout", &self.timeout)
            .finish()
    }
}
