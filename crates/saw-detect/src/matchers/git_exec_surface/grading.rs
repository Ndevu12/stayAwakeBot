//! Grades each command git runs for a repository, and each configuration file it pulls in, at the
//! tier it warrants.

use std::sync::LazyLock;

use std::path::{Path, PathBuf};

use saw_platform::files::exact_paths::{normalised, starts_at_root};
use saw_platform::files::{Disk, path_text};
use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText};
use saw_utils::patterns::{Pattern, PatternError};

use super::SawsOwnHooks;
use super::places::{INSIDE_A_GIT_DIRECTORY, in_git_dir_outside_hooks, joined, own_git_dirs, pointed_files, program_paths, unsafe_location};
use super::surface::{ConfiguredCommand, ExecSurface, Hook, Runs};
use crate::lines::split_lines;
use crate::matchers::base::ContentCheck;
use crate::matchers::command_shape::{fetches_or_decodes_then_runs, not_plain, runs_downloaded_or_decoded_code, split_quotes_joined};
use crate::matchers::content::Corroborators;
use crate::matchers::payload_command::may_run_a_font;
use crate::obfuscation::AnalyzeFile;
use saw_utils::patterns::compiled;

static INLINE_INTERPRETER_CODE: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    let options = r"(?:-[\w:=.-]{1,40}\s{1,8}){0,4}";
    Pattern::ignoring_case(&format!(
        r"(?<![\w.-])(?:(?:node|nodejs|bun)(?:\.exe)?\s{{1,8}}{options}(?:-e|--eval|-p|--print)(?![\w-])|deno\s{{1,8}}eval\b|python[0-9.]{{0,5}}(?:\.exe)?\s{{1,8}}{options}-c(?![\w-])|(?:perl|ruby)\s{{1,8}}{options}-[a-zA-Z]{{0,4}}[eE](?![\w-])|php\s{{1,8}}{options}-r(?![\w-])|osascript\s{{1,8}}{options}-e(?![\w-])|(?:sh|bash|zsh|dash|ksh)\s{{1,8}}{options}-[a-zA-Z]{{0,4}}c(?![\w-])|(?:pwsh|powershell)(?:\.exe)?\s{{1,8}}{options}-(?:c|command|e|ec|encodedcommand)(?![\w-]))"
    ))
});
static RENAMES_PROGRAMS: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    Pattern::new(r"(?m)^[ \t]{0,40}(?:export[ \t]{1,8})?PATH=|\balias[ \t]{1,8}[\w.-]|\bfunction[ \t]{1,8}[\w.-]|[\w.-]{1,100}[ \t]{0,8}\([ \t]{0,8}\)")
});

/// How strongly something git runs is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Confirmed,
    Heuristic,
    Informational,
}

/// How one thing git runs is graded, and the files a remediation would remove.
pub struct Judgement {
    pub tier: Tier,
    pub place: PathBuf,
    pub subject: String,
    pub reason: String,
    pub value: Option<SurrogateText>,
    pub payload_files: Vec<PathBuf>,
    pub command: Option<ConfiguredCommand>,
    pub hook: Option<Hook>,
}

impl Judgement {
    /// Build a judgement. Takes the tier, where it was found, what it is and why. Returns it, with no
    /// value and no payload files.
    pub fn new(tier: Tier, place: &Path, subject: &str, reason: String) -> Judgement {
        Judgement { tier, place: place.to_path_buf(), subject: subject.to_string(), reason, value: None, payload_files: Vec::new(), command: None, hook: None }
    }

    /// Set the value the judgement names. Takes it. Returns the judgement.
    fn valued(mut self, value: Option<SurrogateText>) -> Judgement {
        self.value = value;
        self
    }
}

/// Grades one repository's surface against the known payloads.
pub struct Grader<'g> {
    pub(super) surface: &'g ExecSurface,
    pub(super) disk: &'g dyn Disk,
    pub(super) payload_check: (&'g ContentCheck, &'g Corroborators),
    pub(super) max_bytes: u64,
    pub(super) font_tools: &'g [String],
    pub(super) saws_own_hooks: &'g SawsOwnHooks,
    pub(super) analyze: &'g AnalyzeFile,
}

/// Tell whether a line is a comment. Takes the line. Returns the answer.
pub(super) fn is_comment(line: &str) -> bool {
    line.trim_start_matches(is_space).starts_with('#')
}

impl Grader<'_> {
    /// Name the known payload a text matches. Takes the text. Returns its signature id, or None.
    pub(super) fn known_payload(&self, text: &str) -> Result<Option<String>, PatternError> {
        self.payload_check.0.check(SurrogateStr::Text(text), self.payload_check.1)
    }

    /// Tell whether a script runs a font file on one of its live lines. Takes the script. Returns the
    /// answer, a plain call of a font tool let through unless the script sets PATH or defines a
    /// function or an alias.
    pub(super) fn runs_a_font(&self, text: &str) -> Result<bool, PatternError> {
        let lifts = !compiled(&RENAMES_PROGRAMS)?.is_match(text)?;
        for line in split_lines(text).into_iter().filter(|line| !is_comment(line)) {
            if may_run_a_font(SurrogateStr::Text(line), self.font_tools, lifts)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Read a file a command names, within the largest size read. Takes its path. Returns its text,
    /// empty when it cannot be read, or None when it is too large or cannot be looked at.
    fn text_of(&self, path: &Path) -> Option<String> {
        let size = self.disk.size(path)?;
        (size <= self.max_bytes).then(|| self.disk.read_regular_text(path).unwrap_or_default())
    }

    /// Say what a file a command names carries. Takes its path. Returns the reason, None for none,
    /// or why a search stopped.
    fn carried_by(&self, path: &Path) -> Result<Option<String>, PatternError> {
        let Some(text) = self.text_of(path) else { return Ok(None) };
        if !text.is_empty()
            && let Some(id) = self.known_payload(&text)?
        {
            return Ok(Some(id));
        }
        if text.contains('\0') {
            return Ok(None);
        }
        for line in split_lines(&text).into_iter().filter(|line| !is_comment(line)) {
            if fetches_or_decodes_then_runs(split_quotes_joined(SurrogateStr::Text(line))?.view())? {
                return Ok(Some("a program that downloads or decodes code and runs it".to_string()));
            }
        }
        Ok(self.runs_a_font(&text)?.then(|| "a program that runs a font file".to_string()))
    }

    /// Grade a configured command. Takes it. Returns the judgement, None for one that runs nothing,
    /// or why a search stopped.
    pub fn command(&self, configured: &ConfiguredCommand) -> Result<Option<Judgement>, PatternError> {
        let (key, place, value) = (configured.key.as_str(), configured.source.as_path(), &configured.value);
        let base = self.surface.work_tree_of(&configured.git_dir);
        let value_text = || value.as_deref().map(SurrogateText::from);
        let judged = |tier, reason: &str| Some(Judgement::new(tier, place, key, reason.to_string()).valued(value_text()));
        if configured.runs == Runs::EnablesTransport {
            let always = value.as_deref().unwrap_or_default().trim_matches(is_space).to_lowercase() == "always";
            return Ok(if always { judged(Tier::Heuristic, "switches on a transport that runs a command line") } else { None });
        }
        if configured.runs == Runs::HooksDirectory {
            let Some(folder) = value.as_deref().filter(|folder| !folder.is_empty()) else { return Ok(None) };
            let expanded = self.disk.expand_user(Path::new(folder));
            let directory = normalised(&if starts_at_root(&expanded) { expanded } else { joined(base, Path::new(folder)) });
            return Ok(match unsafe_location(&directory, self.surface, self.disk) {
                Some(why) => judged(Tier::Heuristic, &format!("runs hooks from a directory {why}")),
                None => judged(Tier::Informational, "runs hooks from this directory"),
            });
        }
        let Some(text) = configured.command.as_deref().filter(|text| !text.is_empty()) else { return Ok(None) };
        if let Some(id) = self.known_payload(text)? {
            return Ok(judged(Tier::Confirmed, &format!("its command matches {id}")));
        }
        if may_run_a_font(SurrogateStr::Text(text), self.font_tools, true)? {
            return Ok(judged(Tier::Confirmed, "its command runs a font file"));
        }
        let mut carriers: Vec<(PathBuf, String)> = Vec::new();
        for path in pointed_files(text, self.surface, base, self.disk) {
            if let Some(found) = self.carried_by(&path)? {
                carriers.push((path, found));
            }
        }
        if let Some((_, found)) = carriers.first() {
            let mut judgement = Judgement::new(Tier::Confirmed, place, key, format!("runs a file that matches {found}")).valued(value_text());
            judgement.payload_files = carriers.into_iter().map(|(path, _)| path).collect();
            return Ok(Some(judgement));
        }
        if runs_downloaded_or_decoded_code(SurrogateStr::Text(text))? {
            return Ok(judged(Tier::Confirmed, "it downloads or decodes code and runs it"));
        }
        let reasons = self.reasons(configured, text, base)?;
        Ok(if reasons.is_empty() { judged(Tier::Informational, "git runs this command") } else { judged(Tier::Heuristic, &reasons.join("; ")) })
    }

    /// Explain what about a command line is configured the way malicious setups are. Takes the
    /// command, its line and the folder git runs it from. Returns the reasons, or why a search stopped.
    fn reasons(&self, configured: &ConfiguredCommand, text: &str, base: &Path) -> Result<Vec<String>, PatternError> {
        let mut reasons = Vec::new();
        if configured.runs == Runs::ExtTransport {
            reasons.push("rewrites a remote address into a command line".to_string());
        }
        if configured.fires_on_its_own {
            reasons.extend(not_plain(SurrogateStr::Text(text))?.into_iter().map(|why| format!("git runs it on its own and {why}")));
            if reasons.is_empty() {
                reasons.push("git runs a program this repository names, on its own".to_string());
            }
        } else if !configured.key.to_lowercase().starts_with("alias.") && compiled(&INLINE_INTERPRETER_CODE)?.is_match_text(split_quotes_joined(SurrogateStr::Text(text))?.view())? {
            reasons.push("hands code to an interpreter inline".to_string());
        }
        if let Some(why) = program_paths(text, base, self.disk).iter().find_map(|program| unsafe_location(program, self.surface, self.disk)) {
            reasons.push(format!("runs a program {why}"));
        }
        Ok(reasons)
    }

    /// Grade each configuration file the surface pulls in. Returns a judgement for each one read
    /// from where others can plant code.
    pub fn includes(&self) -> Vec<Judgement> {
        let own = own_git_dirs(self.surface, self.disk);
        let mut found = Vec::new();
        for include in &self.surface.includes {
            let why = unsafe_location(&include.target, self.surface, self.disk);
            if let Some(why) = why.filter(|why| *why != INSIDE_A_GIT_DIRECTORY)
                && !in_git_dir_outside_hooks(&include.target, &own, self.disk)
            {
                let reason = format!("pulls configuration from a file {why}");
                found.push(Judgement::new(Tier::Heuristic, &include.source, "include", reason).valued(Some(path_text(&include.target))));
            }
        }
        found
    }
}
