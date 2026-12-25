//! What a coding agent on this machine may run without asking.
//!
//! An agent opens directories as its normal operation and runs unattended. Where it holds a standing
//! approval, a proposal becomes an action with nobody present to see it.

pub mod grading;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use saw_platform::files::{read_regular, Follow};
use saw_platform::sandbox::paths::expand_user;

pub use grading::{matches_anything, parsed, standing_of, values_under, Standing};

use super::document::WHAT_A_CLEAN_AUDIT_MEANS;
use saw_platform::files::path_text;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::models::{could_not_read, HygieneIssue};
use super::outcome::CheckStopped;

/// An agent is given standing approval to run risky commands.
pub const APPROVES_RISKY_ID: &str = "agent-approves-risky-commands";
/// An agent runs what it proposes without asking.
pub const RUNS_WITHOUT_ASKING_ID: &str = "agent-runs-without-asking";
/// The agents could not be examined.
pub const AGENTS_NOT_EXAMINED_ID: &str = "agents-not-examined";

/// How an agent's configuration file is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    Json,
    Toml,
}

/// One coding agent saw knows, and where its configuration lives, `~` meaning the home folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownAgent {
    pub name: &'static str,
    pub config: &'static str,
    pub format: ConfigFormat,
}

/// The coding agents saw knows, in the order main reads them.
pub const KNOWN_AGENTS: &[KnownAgent] = &[
    KnownAgent { name: "Claude Code", config: "~/.claude/settings.json", format: ConfigFormat::Json },
    KnownAgent { name: "Claude Code", config: "~/.claude/settings.local.json", format: ConfigFormat::Json },
    KnownAgent { name: "Cursor", config: "~/.cursor/cli-config.json", format: ConfigFormat::Json },
    KnownAgent { name: "Codex", config: "~/.codex/config.toml", format: ConfigFormat::Toml },
];

/// One coding agent on this machine, and the file holding what it may do unasked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agent {
    pub name: String,
    pub config: PathBuf,
    pub format: ConfigFormat,
}

/// Find every known agent configuration on this machine. Takes the known agents and the home folder
/// `~` names. Returns the agents whose configuration is a file.
pub fn installed(known: &[KnownAgent], home: &Path) -> Vec<Agent> {
    known
        .iter()
        .map(|agent| Agent { name: agent.name.to_string(), config: expand_user(agent.config, home), format: agent.format })
        .filter(|agent| std::fs::metadata(&agent.config).is_ok_and(|found| found.is_file()))
        .collect()
}

/// Read a configuration file as strict UTF-8 text, each line ending made a line feed. Takes the
/// path. Returns the text. Returns None for a file that cannot be read, and for one that is not UTF-8.
fn configuration_text(path: &Path) -> Option<String> {
    let bytes = read_regular(path, u64::MAX, Follow::Links, None).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    Some(if text.contains('\r') { text.replace("\r\n", "\n").replace('\r', "\n") } else { text })
}

/// Grade what each agent grants. Takes the agents. Returns their standings and the configurations
/// that could not be read, or what stopped the grading.
pub fn standings(agents: &[Agent]) -> Result<(Vec<Standing>, Vec<PathBuf>), CheckStopped> {
    let mut held = Vec::new();
    let mut unreadable = Vec::new();
    for agent in agents {
        match configuration_text(&agent.config).map(|text| standing_of(agent, &text)).transpose()? {
            Some(Some(standing)) => held.push(standing),
            _ => unreadable.push(agent.config.clone()),
        }
    }
    Ok((held, unreadable))
}

/// Grade what every coding agent on this machine may do without asking. Takes the agents found.
/// Returns the findings, or what stopped the check.
pub fn check_agents(agents: &[Agent]) -> Result<Vec<HygieneIssue>, CheckStopped> {
    let (held, unreadable) = standings(agents)?;
    let mut issues = Vec::new();
    let unasked: BTreeSet<&str> =
        held.iter().filter(|standing| standing.asks_nothing || standing.approves_anything()).map(|standing| standing.agent.name.as_str()).collect();
    if !unasked.is_empty() {
        let mut issue = HygieneIssue::new(
            RUNS_WITHOUT_ASKING_ID,
            "warning",
            format!("{} runs commands without asking", unasked.into_iter().collect::<Vec<_>>().join(", ")),
            "An agent here has no approval step, so anything it proposes runs unattended.",
            "Run `saw harden`.",
        );
        issue.reference = Some(WHAT_A_CLEAN_AUDIT_MEANS.into());
        issues.push(issue);
    }
    let mut risky = BTreeSet::new();
    for standing in &held {
        risky.extend(standing.risky()?);
    }
    if !risky.is_empty() {
        let mut issue = HygieneIssue::new(
            APPROVES_RISKY_ID,
            "warning",
            "An agent here may run risky commands without asking",
            format!("Standing approval covers {}.", risky.into_iter().collect::<Vec<_>>().join(", ")),
            "Run `saw harden`.",
        );
        issue.reference = Some(WHAT_A_CLEAN_AUDIT_MEANS.into());
        issues.push(issue);
    }
    if !unreadable.is_empty() {
        let shown: Vec<SurrogateText> = unreadable.iter().map(|path| path_text(path)).collect();
        issues.push(could_not_read(&shown));
    }
    Ok(issues)
}
