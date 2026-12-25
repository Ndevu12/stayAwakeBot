//! Finds the arguments of a command line that are shell code, decided at the `-c` flag and the
//! program that owns it, and the command lines an entry executes.

use saw_utils::encodings::surrogate_text::SurrogateStr;
use saw_utils::invocation::{is_shell_code_flag, program_index, POSIX_SHELLS, SYSTEM_BIN_DIRS};

use super::super::entry::AutorunEntry;
use super::words::{as_words, name_of};
use saw_utils::shell_words::command_words;

const SHELL_VALUE_OPTIONS: [&str; 4] = ["-o", "+o", "--rcfile", "--init-file"];
const EXTRA_C_FLAG_SHELLS: [&str; 13] =
    ["ash", "busybox", "mksh", "pdksh", "yash", "rbash", "bash5", "sh5", "tcsh", "csh", "fish", "$SHELL", "${SHELL}"];
const SHELL_COMMAND_CARRIERS: [&str; 4] = ["su", "runuser", "script", "flock"];
const BOUNDARY_PROGRAMS: [&str; 10] =
    ["docker", "podman", "nerdctl", "kubectl", "lxc", "machinectl", "distrobox-enter", "chroot", "flatpak", "ssh"];

fn is_c_flag_shell(word: &str) -> bool {
    POSIX_SHELLS.contains(&word) || EXTRA_C_FLAG_SHELLS.contains(&word)
}

/// List the arguments of a command line that are shell code: the word after a `-c` a shell or a
/// shell-command carrier owns, and the code inside `env -S "…"`. Takes the words. Returns the code.
pub fn shell_code_args(argv: &[String]) -> Vec<String> {
    if crosses_a_boundary(argv) {
        return Vec::new();
    }
    let mut code = Vec::new();
    let last = argv.len().saturating_sub(1);
    for (n, arg) in argv.iter().enumerate().take(last) {
        if n == 0 || !is_shell_code_flag(SurrogateStr::from(arg.as_str())) {
            continue;
        }
        if shell_owns_the_flag(argv, n) || argv[..n].iter().any(|word| SHELL_COMMAND_CARRIERS.contains(&name_of(word).as_str())) {
            code.push(argv[n + 1].clone());
        }
    }
    for (n, arg) in argv.iter().enumerate().take(last) {
        if (arg == "-S" || arg == "--split-string") && name_of(&argv[(n + argv.len() - 1) % argv.len()]) == "env" {
            code.extend(shell_code_args(&command_words(&argv[n + 1])));
        }
    }
    code
}

/// Tell whether the program owning the `-c` at a position is a shell, looking back past the shell's
/// own options. Takes the words and the flag's position. Returns the answer.
fn shell_owns_the_flag(argv: &[String], flag: usize) -> bool {
    let mut i = flag as i64 - 1;
    while i >= 0 {
        let word = &argv[i as usize];
        if is_c_flag_shell(&name_of(word)) || is_c_flag_shell(word) {
            return true;
        }
        if word.starts_with('-') || word.starts_with('+') {
            i -= 1;
        } else if i > 0 && SHELL_VALUE_OPTIONS.contains(&argv[i as usize - 1].as_str()) {
            i -= 2;
        } else {
            return false;
        }
    }
    false
}

/// Tell whether a command line runs somewhere other than this host: its program is a container,
/// remote or chroot launcher, named bare or installed in a system folder. Takes the words. Returns
/// the answer.
pub fn crosses_a_boundary(argv: &[String]) -> bool {
    if argv.is_empty() {
        return false;
    }
    let program = &argv[program_index(&as_words(argv)).min(argv.len() - 1)];
    if !BOUNDARY_PROGRAMS.contains(&name_of(program).as_str()) {
        return false;
    }
    let parent = python_dirname(program);
    parent.is_empty() || SYSTEM_BIN_DIRS.contains(&parent.as_str())
}

/// Give a path's folder as `os.path.dirname` does: everything before the last slash, trailing
/// slashes dropped unless it is only slashes. Takes the path. Returns the folder.
pub fn python_dirname(path: &str) -> String {
    let head = path.rfind('/').map_or("", |at| &path[..=at]);
    if head.chars().all(|c| c == '/') { head.to_string() } else { head.trim_end_matches('/').to_string() }
}

/// List every command line an entry executes, as words, its own command line first and each
/// declared shell line after it unless the command line is exact, without repeats. Takes the entry.
/// Returns them.
pub fn command_argvs(entry: &AutorunEntry) -> Vec<Vec<String>> {
    let mut candidates = Vec::new();
    if !entry.argv.is_empty() {
        candidates.push(entry.argv.clone());
    }
    if !entry.argv_is_exact {
        candidates.extend(entry.shell_lines.iter().map(|line| command_words(line)));
    }
    let mut out: Vec<Vec<String>> = Vec::new();
    for candidate in candidates {
        if !candidate.is_empty() && !out.contains(&candidate) {
            out.push(candidate);
        }
    }
    out
}
