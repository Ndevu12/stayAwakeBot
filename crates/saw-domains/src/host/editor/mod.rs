//! The editor check: whether an editor of the VS Code family lets a folder run tasks when it is
//! opened, trusts what it opens, or lets chat and agent tools run terminal commands unprompted.
//! Every editor of the family found on this machine is graded with the one set of checks.

pub mod auto_approve;
pub mod settings;

use std::path::Path;
use std::sync::LazyLock;

use saw_platform::files::presence::{grade, Grade};
use saw_platform::files::{read_regular, Follow};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::{Pattern, PatternError};

use crate::host::document::WHAT_A_CLEAN_AUDIT_MEANS;
use crate::host::editors::{Editor, Found};
use crate::host::models::{could_not_read, HygieneIssue};
use crate::host::outcome::CheckStopped;

pub use settings::{setting_for, Setting, AUTO_APPROVE, EDITORS_NOT_EXAMINED_ID, SETTING_FOR};

type Compiled = LazyLock<Result<Pattern, PatternError>>;

static AUTOMATIC_TASKS_VALUE: Compiled = LazyLock::new(|| Pattern::new(r#""task\.allowAutomaticTasks"\s*:\s*"([^"]+)""#));
static TRUST_TURNED_OFF: Compiled = LazyLock::new(|| Pattern::new(r#""security\.workspace\.trust\.enabled"\s*:\s*false"#));
static UNTRUSTED_FILES_OPEN: Compiled = LazyLock::new(|| Pattern::new(r#""security\.workspace\.trust\.untrustedFiles"\s*:\s*"open""#));
static TRUST_ASKED_ALWAYS: Compiled = LazyLock::new(|| Pattern::new(r#""security\.workspace\.trust\.startupPrompt"\s*:\s*"always""#));
static EMPTY_WINDOW_UNTRUSTED: Compiled = LazyLock::new(|| Pattern::new(r#""security\.workspace\.trust\.emptyWindow"\s*:\s*false"#));

/// What every editor finding tells the operator to run.
const RUN_HARDEN: &str = "Run `saw harden`.";

/// The name the findings carry when one settings file is graded on its own.
pub const ONE_SETTINGS_FILE_NAME: &str = "This editor";

fn found(text: &str, compiled: &'static Compiled) -> Result<bool, PatternError> {
    compiled.as_ref().map_err(Clone::clone)?.is_match(text)
}

fn editor_issue(id: &str, title: String, detail: &str) -> HygieneIssue {
    HygieneIssue::new(id, "warning", title, detail, RUN_HARDEN).with_reference(WHAT_A_CLEAN_AUDIT_MEANS)
}

/// Write a path in main's text for it. Takes the path. Returns its text, with a lone surrogate for
/// each byte that is not UTF-8.
#[cfg(unix)]
fn shown_path(path: &Path) -> SurrogateText {
    saw_platform::files::path_text(path)
}

/// Write a path in main's text for it. Takes the path. Returns its text.
#[cfg(not(unix))]
fn shown_path(path: &Path) -> SurrogateText {
    path.display().to_string().into()
}

/// Grade one editor's settings text. Takes the text and the editor's name. Returns a finding for
/// each answer the settings do not hold, or why a search stopped.
pub fn grade_settings(text: &str, name: &str) -> Result<Vec<HygieneIssue>, PatternError> {
    let mut issues = Vec::new();
    let automatic_tasks = AUTOMATIC_TASKS_VALUE.as_ref().map_err(Clone::clone)?.search(text)?;
    match automatic_tasks.as_ref().and_then(|value| value.group(1)) {
        None => issues.push(editor_issue(
            "editor-autotasks-default",
            format!("{name} automatic tasks are not explicitly disabled"),
            "A folder can auto-run tasks when it is opened.",
        )),
        Some(value) if value != "off" => {
            issues.push(editor_issue("editor-autotasks-on", format!("{name} automatic tasks are enabled"), "Folder-open tasks run without confirmation."))
        }
        Some(_) => {}
    }
    if found(text, &TRUST_TURNED_OFF)? {
        issues.push(editor_issue("editor-workspace-trust-off", format!("{name} Workspace Trust is disabled"), "Untrusted folders run code freely."));
    }
    if found(text, &UNTRUSTED_FILES_OPEN)? {
        issues.push(editor_issue(
            "editor-untrusted-files-open",
            format!("{name} opens untrusted files without prompting"),
            "Untrusted files open without the trust prompt.",
        ));
    }
    if auto_approve::approves_everything(text)? {
        issues.push(HygieneIssue::new(
            "editor-autoapprove-all",
            "warning",
            &format!("{name} auto-approves ALL terminal commands for chat/agent tools"),
            "Anything an AI agent proposes runs unprompted.",
            RUN_HARDEN,
        ));
    } else {
        let risky = auto_approve::risky_autoapprove_entries(text)?;
        if !risky.is_empty() {
            issues.push(editor_issue(
                "editor-autoapprove-risky",
                format!("{name} auto-approves risky terminal commands for chat/agent tools"),
                &format!("An AI agent runs {} unprompted.", risky.join(", ")),
            ));
        }
        if !auto_approve::approved_autoapprove_keys(text)?.is_empty() {
            issues.push(editor_issue(
                "editor-autoapprove-commands",
                format!("{name} auto-approves terminal commands for chat/agent tools"),
                "An AI agent runs those commands without asking.",
            ));
        }
    }
    if !found(text, &TRUST_ASKED_ALWAYS)? {
        issues.push(editor_issue(
            "editor-trust-not-asked",
            format!("{name} does not ask whether to trust a folder every time it opens one"),
            "A folder trusted once runs its tasks and settings without asking again.",
        ));
    }
    if !found(text, &EMPTY_WINDOW_UNTRUSTED)? {
        issues.push(editor_issue("editor-empty-window-trusted", format!("{name} trusts a window with no folder open"), "Files opened there run with full trust."));
    }
    Ok(issues)
}

/// Read a settings file the way main reads it: UTF-8 with undecodable bytes dropped, and every line
/// ending turned into a newline. Takes the path. Returns the text, or none for a file that could not
/// be read.
fn settings_text(path: &Path) -> Option<String> {
    let bytes = read_regular(path, u64::MAX, Follow::Links, None).ok()?;
    let decoded: String = bytes.utf8_chunks().map(|chunk| chunk.valid()).collect();
    Some(decoded.replace("\r\n", "\n").replace('\r', "\n"))
}

/// Grade every editor of the family found on this machine. Takes what the search for editors
/// found. Returns the findings, or what stopped the check.
pub fn check_editors(found: &Found) -> Result<Vec<HygieneIssue>, CheckStopped> {
    let stopped = |error: PatternError| CheckStopped { kind: "PatternError".into(), message: error.to_string() };
    let mut issues = Vec::new();
    let mut unread: Vec<SurrogateText> = found.unreadable.iter().map(|path| shown_path(path)).collect();
    for Editor { name, settings } in &found.editors {
        let text = match grade(settings) {
            Grade::Unverified => None,
            _ => settings_text(settings),
        };
        match text {
            Some(text) => issues.extend(grade_settings(&text, name).map_err(stopped)?),
            None => unread.push(shown_path(settings)),
        }
    }
    if !unread.is_empty() {
        issues.push(could_not_read(&unread));
    }
    if !found.not_modelled.is_empty() {
        let issue = HygieneIssue::new(
            EDITORS_NOT_EXAMINED_ID,
            "unknown",
            "An editor on this machine could not be checked",
            "No result covers its settings.",
            "Check its auto-run and trust settings yourself.",
        );
        issues.push(issue.with_reference(WHAT_A_CLEAN_AUDIT_MEANS));
    }
    Ok(issues)
}

/// Grade one settings file on its own, for a test that names the file it acts on. Takes the path. Returns the
/// findings under the name `This editor`, or what stopped the check.
pub fn check_settings_file(settings: &Path) -> Result<Vec<HygieneIssue>, CheckStopped> {
    let one = Editor { name: ONE_SETTINGS_FILE_NAME.to_string(), settings: settings.to_path_buf() };
    check_editors(&Found { editors: vec![one], unreadable: Vec::new(), not_modelled: Vec::new() })
}
