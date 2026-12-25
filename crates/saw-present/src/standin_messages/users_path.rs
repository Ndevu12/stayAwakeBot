//! What `saw govern install`, `status` and `uninstall` say where the user's own Path puts the
//! stand-in in front of git: what a new terminal runs, and why Path was left unchanged.

const CHECK_YOUR_PATH: &str = "Check it in \"Edit environment variables for your account\", then run this command again.";

/// Say which tools a new terminal checks.
pub fn new_terminals_check(tools: &[&str]) -> String {
    format!("saw govern: new terminals check incoming updates to {} before they land.", tools.join(" and "))
}

/// Say a new terminal still runs a tool from folders of the system's Path, and how to cover it.
pub fn systems_path_comes_first(tool: &str, folders: &[String]) -> String {
    let folders = folders.join(" and ");
    format!(
        "{}\n  to cover them, an administrator moves {folders} from the system Path to the end of your own Path.\n  other accounts on this computer then no longer find {tool} there.",
        not_covered_yet(tool, &folders)
    )
}

/// Say a new terminal still runs a tool from folders of the user's own Path, and how to cover it.
pub fn users_path_comes_first(tool: &str, folders: &[String]) -> String {
    format!("{}\n  to cover them: saw govern install", not_covered_yet(tool, &folders.join(" and ")))
}

fn not_covered_yet(tool: &str, folders: &str) -> String {
    format!("saw govern: new terminals do not check updates to {tool} yet: another {tool} comes first on Path, in {folders}.")
}

/// Say a new terminal finds a tool with no stand-in in place for it, and how to cover it.
pub fn standin_not_in_place(tool: &str) -> String {
    format!("saw govern: new terminals do not check updates to {tool} yet: the stand-in for {tool} is not in place.\n  to cover them: saw govern install")
}

/// Say it is not known whether new terminals check a tool, naming the entries of Path that decide it.
pub fn tool_not_known(tool: &str, entries: &[String]) -> String {
    format!(
        "saw govern: whether new terminals check updates to {tool} is not known: before saw's folder, Path lists {}, not written as a full folder name.\n  write the full name or take it out, then run: saw govern status",
        entries.join(" and ")
    )
}

/// Say it is not known whether this terminal checks updates, naming the entries of Path that decide it.
pub fn this_terminal_not_known(entries: &[String]) -> String {
    format!("  this terminal: not known, its Path lists {} before saw's folder.", entries.join(" and "))
}

/// Say programs that are open need a restart.
pub fn open_programs_need_a_restart() -> &'static str {
    "  restart programs already open, editors and their terminals included, for them to see the change."
}

/// Say whether this terminal checks a tool.
pub fn this_terminal(on: bool) -> &'static str {
    if on { "  this terminal: on" } else { "  this terminal: off" }
}

/// Say whether new Git Bash windows check updates.
pub fn git_bash(on: bool) -> &'static str {
    if on { "  Git Bash: on in new windows" } else { "  Git Bash: off. To cover it: saw govern install" }
}

/// Say how to undo the install.
pub fn undo_any_time() -> &'static str {
    "  undo any time: saw govern uninstall"
}

/// Say the stand-in in place differs from this saw's, and how to refresh it.
pub fn standin_out_of_date() -> &'static str {
    "  the stand-in in place is not the one this saw has. Bring it up to date with: saw govern install"
}

/// Say the stand-in is out of the user's Path.
pub fn taken_off_path() -> &'static str {
    "saw govern: took the stand-in back out.\n  open a new terminal for it to take effect."
}

/// Say running programs were not told of the change to Path.
pub fn change_not_announced() -> &'static str {
    "saw govern: Windows did not pass on the change to Path. Sign out and in again for new terminals to see it."
}

/// Say Path holds what saw does not change, and what to do.
pub fn path_is_not_text() -> &'static str {
    "saw govern: your Path is not stored as plain text, so saw left it as it is. Save it again in \"Edit environment variables for your account\", then run this command again."
}

/// Say a folder cannot be put on Path.
pub fn folder_not_for_path(folder: &str) -> String {
    format!("saw govern: {folder} cannot be on Path, where a folder's name cannot hold ; % or \". Your Path is unchanged.")
}

/// Say Path has no room for another folder.
pub fn path_too_long() -> &'static str {
    "saw govern: your Path is too long to add a folder to, so saw left it as it is. Take out folders you no longer need, then run this command again."
}

/// Say something else changed Path meanwhile.
pub fn path_changed_meanwhile() -> &'static str {
    "saw govern: your Path changed while saw was reading it, so saw left it as it is. Run this command again."
}

/// Say Path could not be read.
pub fn path_not_read(error: &str) -> String {
    format!("saw govern: your Path could not be read, so saw left it as it is: {error}")
}

/// Say Path could not be changed.
pub fn path_not_written(error: &str) -> String {
    format!("saw govern: your Path could not be changed: {error}. {CHECK_YOUR_PATH}")
}

/// Say Path was changed and could not be read again.
pub fn path_not_read_back(error: &str) -> String {
    format!("saw govern: your Path was changed, and reading it back failed: {error}. {CHECK_YOUR_PATH}")
}

/// Say Path was changed and does not hold what saw wrote.
pub fn path_reads_back_differently() -> String {
    format!("saw govern: your Path was changed, and it does not hold what saw wrote. {CHECK_YOUR_PATH}")
}

/// Say what a new terminal runs is not known.
pub fn new_terminals_not_known() -> &'static str {
    "saw govern: Path could not be read, so whether new terminals are covered is not known."
}
