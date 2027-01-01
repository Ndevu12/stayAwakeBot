//! The matchers: one detection technique each, named by the `matcher` field of the signatures it
//! serves.

pub mod base;
pub mod command_shape;
pub mod compose;
pub mod config_secret;
pub mod credential_shape;
pub mod content;
pub mod credential_names;
pub mod dependency_audit;
pub mod destructive;
pub mod dockerfile;
pub mod remote_loader;
pub mod editor_task;
pub mod file_path;
pub mod filename;
pub mod git_exec_surface;
pub mod git_history;
pub mod heuristic;
pub mod installed_package_audit;
pub mod logged_credential;
pub mod known_file;
pub mod kubernetes;
pub mod npm_manifest;
pub mod obfuscation;
pub mod payload_command;
pub mod structural;
pub mod symlink;
pub mod task_package_script;
pub mod weakness;
pub mod workflow;

use std::fmt;
use std::path::Path;

use saw_model::finding::{Confidence, Finding, Remediation};
use saw_platform::deadline::Deadline;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::JsonError;
use saw_utils::yaml::YamlError;

use saw_utils::patterns::PatternError;
use crate::dependencies::installed::ScanPlace;
use crate::matchers::git_exec_surface::GitExecView;
use crate::matchers::git_history::{HistoryNote, HistoryView};
use crate::matchers::symlink::Links;
use crate::obfuscation::AnalysisError;
use crate::signatures::Signature;

pub use file_path::FilePath;

/// The name of every matcher a signature may name, in the order main registers them.
pub const MATCHER_NAMES: [&str; 22] = [
    "content",
    "filename",
    "structural-json",
    "heuristic",
    "git-history",
    "obfuscation",
    "destructive",
    "remote-loader",
    "npm-manifest",
    "workflow-yaml",
    "dependency-audit",
    "installed-package-audit",
    "symlink",
    "git-exec-surface",
    "task-package-script",
    "config-secret",
    "credential-shape",
    "logged-credential",
    "known-file",
    "dockerfile",
    "kubernetes-yaml",
    "compose-yaml",
];

/// What a matcher reads: the files of one scanned folder and their text.
pub trait Target {
    /// List the files to scan. Returns their paths, relative to the scanned folder and written with
    /// `/`, every byte of each name kept.
    fn files(&self) -> Vec<FilePath>;

    /// Read a file as text. Takes its relative path. Returns the text, or None for a file not read.
    fn read_text(&self, path: &FilePath) -> Option<String>;

    /// Read a file for the content checks. Takes its relative path. Returns each window of its text
    /// with the count of lines before it.
    fn source_windows(&self, path: &FilePath) -> Vec<(u64, String)>;

    /// Read a file's bytes. Takes its relative path and the most bytes to read, None for the whole
    /// file within the scan's size limit. Returns the bytes, or None for a file not read.
    fn read_bytes(&self, path: &FilePath, limit: Option<usize>) -> Option<Vec<u8>>;

    /// Tell whether build outputs are inspected for packed code. Returns the answer.
    fn scan_build_outputs(&self) -> bool;

    /// List the folder's symlinks, without following them. Returns them.
    fn links(&self) -> Links;

    /// Read what git runs for the folder, when the folder is a whole local repository. Returns it
    /// with the disk the files it names are read from, or None.
    fn git_exec_surface(&self) -> Option<GitExecView<'_>>;

    /// Note a part of the folder the scan could not read. Takes why.
    fn record_unread(&self, why: String);

    /// Read the folder's git history. Returns the reads with the merges to check and the folders
    /// the scan leaves out, or None when the folder has no history to read.
    fn git_history(&self) -> Option<HistoryView<'_>>;

    /// Leave a note the git-history matcher writes beside its findings. Takes the note.
    fn record_history_note(&self, note: HistoryNote);

    /// Read the folder whose installed packages the scan reads. Returns it, or None for a target
    /// that does not read a checkout.
    fn installed_place(&self) -> Option<&ScanPlace>;

    /// Tell whether the scan reads every source file of each installed package, as `--deep` asks.
    /// Returns the answer.
    fn deep_scan(&self) -> bool;

    /// Tell whether the scan lists the advisories other than malware that affect the dependencies it
    /// reads. Returns the answer.
    fn dependency_advisories(&self) -> bool;

    /// Tell whether the scan runs the external auditors. Returns the answer.
    fn external_audit(&self) -> bool;

    /// Tell whether the scan names one file rather than a folder. Returns the answer.
    fn names_one_file(&self) -> bool;

    /// List the lockfiles the project holds beside the files to scan, known by name alone.
    fn lockfiles_beside(&self) -> Vec<FilePath> {
        Vec::new()
    }

    /// Give the folder on disk the scan was asked to read, the one the external auditors run in, or
    /// None for a target held elsewhere.
    fn root_folder(&self) -> Option<&Path>;

    /// Leave a note on what the scan covers, once: a note the scan already holds is not added again.
    /// Takes the note.
    fn record_coverage_note(&self, note: String);

    /// Give the deadline reading the target stops at, none for a target given none.
    fn deadline(&self) -> Deadline {
        Deadline::none()
    }
}

/// A finding and the exact text its signature matched, when it matched text.
#[derive(Debug, Clone, PartialEq)]
pub struct MatchedFinding {
    pub finding: Finding,
    pub matched_text: Option<String>,
}

/// One detection technique.
pub trait Matcher {
    /// Return the `matcher` name the signatures this matcher serves carry. Returns it.
    fn handles(&self) -> &'static str;

    /// Tell whether the matcher may scan a folder in separate parts. Returns the answer.
    fn partitionable(&self) -> bool;

    /// Name the file the matcher reads in any letter case to judge another one, None for a file it judges alone.
    fn reads_beside(&self, _path: &FilePath) -> Option<FilePath> {
        None
    }

    /// Tell whether the matcher reads this file to judge another one beside it.
    fn is_read_for(&self, _path: &FilePath) -> bool {
        false
    }

    /// Scan a folder. Takes what to read and the signatures this matcher serves. Returns the
    /// findings in the order they were found, or why the scan stopped incomplete: a pattern that
    /// does not compile or ran past its step budget, or a file main's reader raises on.
    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError>;
}

/// Why a matcher stopped before scanning the whole folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatcherError {
    /// A pattern does not compile or ran past its step budget.
    Pattern(PatternError),
    /// A file raised an error main's reader lets through, named by its path in the folder.
    Unreadable { path: FilePath, error: FileError },
    /// None of the signatures served grades what the matcher found, named.
    Ungradable(String),
    /// The matcher could not go on where main raises out of the scan, so the folder could not be
    /// scanned. Holds why.
    Unscannable(String),
}

/// The error main's reader raises on a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileError {
    Json(JsonError),
    Yaml(YamlError),
}

impl From<JsonError> for FileError {
    fn from(error: JsonError) -> FileError {
        FileError::Json(error)
    }
}

impl From<YamlError> for FileError {
    fn from(error: YamlError) -> FileError {
        FileError::Yaml(error)
    }
}

impl fmt::Display for FileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FileError::Json(error) => error.fmt(formatter),
            FileError::Yaml(error) => error.fmt(formatter),
        }
    }
}

impl From<PatternError> for MatcherError {
    fn from(error: PatternError) -> MatcherError {
        MatcherError::Pattern(error)
    }
}

impl From<AnalysisError> for MatcherError {
    /// A pattern that stopped stays a pattern error; a text main's analysis raises on stops the
    /// scan as main's raise does.
    fn from(error: AnalysisError) -> MatcherError {
        match error {
            AnalysisError::Pattern(error) => MatcherError::Pattern(error),
            past @ AnalysisError::PastTheLastCodePoint(_) => MatcherError::Unscannable(format!("the obfuscation analysis stopped: {past}")),
        }
    }
}

impl fmt::Display for MatcherError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MatcherError::Pattern(error) => error.fmt(formatter),
            MatcherError::Unreadable { path, error } => write!(formatter, "{}: {error}", path.shown()),
            MatcherError::Ungradable(what) => write!(formatter, "{what}"),
            MatcherError::Unscannable(why) => write!(formatter, "{why}"),
        }
    }
}

impl std::error::Error for MatcherError {}

/// Read a remediation verb. Takes the verb. Returns the remediation, manual when the verb names none.
pub fn remediation_of(verb: &str) -> Remediation {
    match verb {
        "recover" => Remediation::Recover,
        "remove-file" => Remediation::RemoveFile,
        "remove-foreign-vscode" => Remediation::RemoveForeignVscode,
        "strip-vscode-settings" => Remediation::StripVscodeSettings,
        "strip-gitignore-markers" => Remediation::StripGitignoreMarkers,
        "remove-git-exec-payload" => Remediation::RemoveGitExecPayload,
        "report" => Remediation::Report,
        _ => Remediation::Manual,
    }
}

/// Name on a finding the other files it was reached through, each once.
pub fn name_files_read(finding: &mut Finding, files: impl IntoIterator<Item = SurrogateText>) {
    for file in files {
        if file != finding.path && !finding.also_reads.contains(&file) {
            finding.also_reads.push(file);
        }
    }
}

/// Start a finding of a signature at a relative path, every other field at its default.
pub fn finding_of(signature: &Signature, path: &FilePath) -> Finding {
    Finding {
        signature_id: signature.id(),
        category: signature.category(),
        severity: signature.severity(),
        path: path.exact().clone(),
        description: signature.description(),
        remediation: remediation_of(&signature.remediation()),
        line: None,
        evidence: None,
        vector: None,
        confidence: Confidence::Confirmed,
        related_paths: Vec::new(),
        payload_paths: Vec::new(),
        commit_sha: None,
        refs: Vec::new(),
        composed_evidence: false,
        advisory_only: false,
        fix_advice: None,
        fixed_version: None,
        dependency_state: None,
        fix_command: None,
        package: None,
        package_name: None,
        reference: None,
        also_reads: Vec::new(),
        went_in: Some(None),
        pre_existing: None, outside_checked_out_history: false,
        matched_text: None,
        test: signature.is_a_test(),
        dated_with: Vec::new(),
        only_in_git: false,
    }
}
