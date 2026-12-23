//! What the stand-in says about a repository on this machine a git command reaches.

use super::trust_command;

/// Say the repository on this machine a command reaches runs programs its own settings start, that git
/// ran without reaching it, and the command that keeps them.
pub fn destination_runs_programs(folder: &str) -> String {
    format!(
        "saw: the repository on this machine this command reaches ({folder}) runs programs its own git settings start. git ran without reaching it. To keep them, run: {}",
        trust_command(Some(folder))
    )
}

/// Say git ran without reaching any repository on this machine, and how to reach one.
pub fn ran_without_reaching_repositories_here() -> &'static str {
    "saw: git ran without reaching any repository on this machine for this command. To reach one, name it in the command and keep its settings with: saw govern trust --repo <folder>"
}

/// Say git ran without reaching any repository on this machine for a command that names one by an
/// address other than its whole folder, and how to reach it.
pub fn name_the_whole_folder(address: &str) -> String {
    format!(
        "saw: git ran without reaching any repository on this machine for this command, which names one as {address}. To reach it, name its whole folder instead, such as /path/to/repository.git, and keep its settings with: saw govern trust --repo <folder>"
    )
}
