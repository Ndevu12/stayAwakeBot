//! What `saw govern install`, `status` and `uninstall` say about the stand-in placed for terminals.

/// Say the stand-in cannot tell where saw is installed.
pub fn saw_not_found() -> &'static str {
    "saw govern: cannot tell where saw is installed; run `saw govern install` from a saw on PATH."
}

/// Say saw cannot tell where this saw is installed.
pub fn this_saw_not_found() -> &'static str {
    "saw govern: cannot tell where this saw is installed; start it by its full path, or put its folder on PATH."
}

/// Say the stand-in is not on this machine.
pub fn standin_not_available() -> &'static str {
    "saw govern: the stand-in is not available on this machine yet."
}

/// Say the stand-in to place was not found.
pub fn standin_not_found() -> &'static str {
    "saw govern: could not find the stand-in to place."
}

/// Say there is no home folder to install in, naming the variable that gives it.
pub fn nowhere_to_install(variable: &str) -> String {
    format!("saw govern: {variable} is not set, so there is nowhere to install.")
}

/// Say a folder could not be made.
pub fn could_not_create(folder: &str) -> String {
    format!("saw govern: could not create {folder}")
}

/// Say a file could not be written.
pub fn could_not_write(file: &str) -> String {
    format!("saw govern: could not write {file}")
}

/// Say a shell file could not be changed, and why.
pub fn could_not_change(file: &str, why: &str) -> String {
    format!("saw govern: could not change {file}, and left it as it was: {why}")
}

/// Say a file could not be removed, and what to do.
pub fn could_not_remove(file: &str) -> String {
    format!("saw govern: could not remove {file}. Close the terminals and editors that use it, then run `saw govern uninstall` again.")
}

/// Say which tools are now checked, or that none was found.
pub fn now_checking(tools: &[&str]) -> String {
    if tools.is_empty() {
        "saw govern: found no git or gh to check updates for.".to_string()
    } else {
        format!("saw govern: now checking incoming updates to {} before they land.", tools.join(" and "))
    }
}

/// Name a shell file that turns the check on for new shells.
pub fn on_for_new_shells(file: &str) -> String {
    format!("  on for new shells in {file}")
}

/// Say new terminals of the operator's shell are not checked, and which shells to use.
pub fn not_on_for_your_shell(shell: &str) -> String {
    format!("  not on for new {shell} terminals: run git and gh in zsh, bash or sh to have their updates checked")
}

/// Say how to turn the check on in this shell, and how to undo it.
pub fn turn_on_now(activate: &str) -> String {
    format!("  to turn it on in this shell now: . {activate}\n  undo any time: saw govern uninstall")
}

/// Say the stand-in was taken back out, and how many shell files changed.
pub fn taken_back(cleaned: usize) -> String {
    format!("saw govern: took the stand-in back out ({cleaned} shell file(s) updated).\n  open a new terminal for it to take effect.")
}

/// Say the check is not installed for terminals, and how to turn it on.
pub fn not_installed() -> &'static str {
    "saw govern: not installed for terminals.\n  turn it on with: saw govern install"
}

/// Say which tools are checked in terminals.
pub fn checking_in_terminals(tools: &[&str]) -> String {
    format!("saw govern: checking updates to {} in terminals.", tools.join(" and "))
}

/// Say this shell checks no tool, and how to turn it on.
pub fn this_shell_is_off() -> &'static str {
    "  this shell: off — open a new terminal, or source the activate file"
}

/// Say which tools this shell checks, all of them or only some.
pub fn this_shell_is_on(checked: &[&str], every_tool: bool) -> String {
    if every_tool { "  this shell: on".to_string() } else { format!("  this shell: on for {}", checked.join(" and ")) }
}

/// Name the program this shell runs for a tool in place of saw's, and say how to turn the check on.
pub fn this_shell_runs_another(tool: &str, program: &str) -> String {
    format!("  this shell: off for {tool}, it runs {program}\n    run `saw govern install` again, then open a new terminal")
}
