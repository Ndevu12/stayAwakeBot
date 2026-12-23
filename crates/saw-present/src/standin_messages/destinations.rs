//! What the stand-in says about a repository on this machine a push goes to.

use super::trust_command;

/// Say the repository on this machine a push goes to runs programs its own settings start, that git
/// ran without them, and the command that keeps them.
pub fn destination_runs_programs(folder: &str) -> String {
    format!(
        "saw: the repository on this machine this push goes to ({folder}) runs programs its own git settings start. git ran without them. To keep them, run: {}",
        trust_command(Some(folder))
    )
}

/// Say git ran without reaching any repository on this machine, and how to reach one.
pub fn ran_without_reaching_repositories_here() -> &'static str {
    "saw: git ran without reaching any repository on this machine for this command. To reach one, name it in the command and keep its settings with: saw govern trust --repo <folder>"
}
