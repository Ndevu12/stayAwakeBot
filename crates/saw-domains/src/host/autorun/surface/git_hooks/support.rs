//! What the support files of a hooks folder contribute to its hooks: their code, the shell command
//! lines among them, and which of them the hooks run through a shell.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::files::{read_regular, Follow};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::invocation::resolve_invocation;
use saw_utils::patterns::PatternError;
use saw_utils::program_text::{decoded_text, stripped};

use super::hook_files::{support_files, unread_text, MAX_SUPPORT_FILES};
use super::support_kind::{digest_file, read_head, support_kind, SupportKind, HEAD_BYTES};
use crate::host::autorun::grade::{runs_as_shell_text, shell_command_lines, spawned_shell_lines, split_command, MAX_SHELL_SCRIPT};

/// The largest support file read as text.
pub const MAX_SUPPORT_FILE: u64 = 1 << 20;
/// The most support text one hooks folder may hold.
pub const MAX_SUPPORT_TOTAL: u64 = 16 << 20;
/// The most support bytes one hooks folder may have fingerprinted.
pub const MAX_DIGEST_TOTAL: u64 = 256 << 20;

/// What a hooks folder's support files contribute: their code, the shell command lines of the shell
/// among them, the programs among them with their text, the names the shell runs through a shell or
/// directly, and the fingerprints of what is only fingerprinted.
#[derive(Debug, Clone, Default)]
pub struct Support {
    pub code: String,
    pub shell_lines: Vec<String>,
    pub programs: Vec<(PathBuf, String)>,
    pub run_by_shell: BTreeSet<String>,
    pub run_directly: BTreeSet<String>,
    pub notes: String,
}

fn base_name(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_string()
}

fn file_name(path: &Path) -> String {
    path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Name the files shell command lines run through a POSIX shell or `source`, and those they execute
/// directly. Takes the lines. Returns both sets of file names.
pub fn shell_run_names(lines: &[String]) -> (BTreeSet<String>, BTreeSet<String>) {
    let (mut by_shell, mut directly) = (BTreeSet::new(), BTreeSet::new());
    for line in lines {
        let argv = split_command(line);
        if argv.len() > 1 && (argv[0] == "." || argv[0] == "source") {
            by_shell.insert(base_name(&argv[1]));
            continue;
        }
        let words: Vec<SurrogateText> = argv.iter().map(|word| SurrogateText::from(word.as_str())).collect();
        let run = resolve_invocation(&words);
        let Some(payload) = run.payload_path.as_ref().map(SurrogateText::with_surrogates_replaced).filter(|path| !path.is_empty()) else {
            continue;
        };
        if run.is_posix_shell {
            by_shell.insert(base_name(&payload));
        } else if run.interpreter.as_ref().map(SurrogateText::with_surrogates_replaced).as_deref() == Some(payload.as_str()) {
            directly.insert(base_name(&payload));
        }
    }
    (by_shell, directly)
}

impl Support {
    /// Give a hook's own shell lines followed by the support's, then the lines of each support
    /// program: read as shell code when a hook or the support's shell runs it as shell, else for the
    /// shell commands it spawns. Takes the hook's own lines. Returns the lines, or why a search
    /// stopped.
    pub fn lines_for(&self, own_lines: &[String]) -> Result<Vec<String>, PatternError> {
        let (mut by_shell, mut directly) = shell_run_names(own_lines);
        by_shell.extend(self.run_by_shell.iter().cloned());
        directly.extend(self.run_directly.iter().cloned());
        let mut lines: Vec<String> = own_lines.iter().chain(&self.shell_lines).cloned().collect();
        for (path, text) in &self.programs {
            let name = file_name(path);
            if by_shell.contains(&name) || (directly.contains(&name) && runs_as_shell_text(text)) {
                lines.extend(shell_command_lines(text)?);
            } else {
                lines.extend(spawned_shell_lines(text)?);
            }
        }
        Ok(lines)
    }
}

fn read_text(path: &Path) -> Option<String> {
    if !fs::metadata(path).is_ok_and(|found| found.is_file()) {
        return None;
    }
    read_regular(path, u64::MAX, Follow::Links, None).ok().map(|bytes| decoded_text(&bytes))
}

/// Read the support files of a hooks folder, marking what could not be read whole as unread. Takes
/// the folder, whether its executable bits mean anything, and the list of places that could not be
/// read. Returns what they contribute, or why a search stopped.
pub fn support_text(folder: &Path, exec_bit_meaningful: &dyn Fn(&Path) -> bool, unread: &mut Vec<SurrogateText>) -> Result<Support, PatternError> {
    let files = support_files(folder, unread);
    if files.len() > MAX_SUPPORT_FILES {
        unread.push(unread_text(folder));
        return Ok(Support::default());
    }
    let exec_bit_meaningful = exec_bit_meaningful(folder);
    let (mut code, mut shell_lines, mut programs, mut notes) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut total, mut digest_total) = (0u64, 0u64);
    for path in files {
        let kind = support_kind(&path, exec_bit_meaningful, &runs_as_shell_text);
        let Ok(size) = fs::metadata(&path).map(|found| found.len()) else {
            unread.push(unread_text(&path));
            continue;
        };
        if matches!(kind, SupportKind::Binary | SupportKind::Notes) {
            digest_total += size;
            let digest = if digest_total <= MAX_DIGEST_TOTAL { digest_file(&path) } else { None };
            let head = if kind == SupportKind::Binary { read_head(&path, HEAD_BYTES) } else { Some(Vec::new()) };
            let (Some(digest), Some(head)) = (digest, head) else {
                unread.push(unread_text(&path));
                continue;
            };
            let before_nul = head.split(|byte| *byte == 0).next().unwrap_or(&[]);
            let prefix = String::from_utf8_lossy(before_nul).into_owned();
            if !stripped(&prefix).is_empty() {
                shell_lines.extend(shell_command_lines(&prefix)?);
                code.push(prefix);
            }
            notes.push(digest);
            continue;
        }
        total += size;
        if size > MAX_SUPPORT_FILE || total > MAX_SUPPORT_TOTAL {
            unread.push(unread_text(&path));
            continue;
        }
        let Some(text) = read_text(&path) else {
            unread.push(unread_text(&path));
            continue;
        };
        code.push(text.clone());
        match kind {
            SupportKind::Program => programs.push((path, text)),
            SupportKind::Shell if text.chars().count() > MAX_SHELL_SCRIPT => unread.push(unread_text(&path)),
            SupportKind::Shell => shell_lines.extend(shell_command_lines(&text)?),
            _ => {}
        }
    }
    let (run_by_shell, run_directly) = shell_run_names(&shell_lines);
    Ok(Support { code: code.join("\n"), shell_lines, programs, run_by_shell, run_directly, notes: notes.join("\n") })
}
