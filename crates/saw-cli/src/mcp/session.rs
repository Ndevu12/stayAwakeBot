//! The answers one running `saw mcp` gives and remembers: a scan of paths that have not changed,
//! and the machine's audit, stand until asked again.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};

use saw_utils::json::document::Document;

use saw_platform::sandbox::Sandbox;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::arguments::{self, Outcome, Parsed, Value as Given};
use crate::commands;

use super::governed_update::{governed, Governed};
use super::tree_identity::files_identity;
use super::verdicts::{audit_verdict, scan_verdict, Printed, NOT_VERIFIED};
use super::{CommandRun, McpRun};

/// What saw answered a question: the verdict, whether a governed update was applied, the document
/// and the release that answered.
pub(super) struct Answer {
    pub verdict: String,
    pub applied: Option<bool>,
    pub document: Option<Document>,
    pub release: Option<String>,
}

impl Answer {
    /// Answer a question whose document saw could not carry: not verified, naming no release.
    pub(super) fn missing() -> Answer {
        Answer { verdict: NOT_VERIFIED.into(), applied: None, document: None, release: None }
    }
}

/// A verdict and the document it came from.
#[derive(Clone)]
struct Judged {
    verdict: String,
    document: Option<Document>,
}

impl Judged {
    fn not_verified() -> Judged {
        Judged { verdict: NOT_VERIFIED.into(), document: None }
    }
}

/// The answers one running `saw mcp` remembers, and the temporary folders it made.
pub(super) struct Session<'a> {
    needs: &'a McpRun<'a>,
    sandbox: Sandbox,
    remembered: HashMap<Vec<u8>, Judged>,
    audit: Option<Judged>,
}

impl<'a> Session<'a> {
    /// Open a session that remembers nothing yet.
    pub(super) fn new(needs: &'a McpRun<'a>) -> Session<'a> {
        Session { needs, sandbox: Sandbox::new(needs.environment.clone()), remembered: HashMap::new(), audit: None }
    }

    /// Scan these paths, giving the answer already given while none of them has changed.
    pub(super) fn scan_paths(&mut self, paths: &[String]) -> Answer {
        let identity = files_identity(paths, &self.needs.environment.home());
        if let Some(judged) = identity.as_ref().and_then(|identity| self.remembered.get(identity)) {
            return self.released(judged.clone());
        }
        let line = command_line(&["scan", "--json", "--no-stream"]).map(|mut parsed| {
            parsed.values.insert("paths".into(), Given::Paths(paths.iter().map(SurrogateText::from).collect()));
            parsed
        });
        let Some(judged) = self.judged(self.needs.scan, line, scan_verdict) else { return self.forgotten() };
        if judged.verdict != NOT_VERIFIED && let Some(identity) = identity {
            self.remembered.insert(identity, judged.clone());
        }
        self.released(judged)
    }

    /// Audit this machine, giving the first answer again until asked to run it again.
    pub(super) fn audit(&mut self, again: bool) -> Answer {
        if let Some(judged) = self.audit.clone().filter(|_| !again) {
            return self.released(judged);
        }
        let line = command_line(&["audit", "--json", "--no-stream"]);
        let Some(judged) = self.judged(self.needs.audit, line, audit_verdict) else { return self.forgotten() };
        if judged.verdict != NOT_VERIFIED {
            self.audit = Some(judged.clone());
        }
        self.released(judged)
    }

    /// Check an incoming update in a holding folder of saw's, applied on a clean or residue verdict.
    pub(super) fn govern(&mut self, repo: &str, tool: &str, args: &[String]) -> Answer {
        let Ok(holding) = self.sandbox.scratch().new_dir("an agent's governed update", None) else {
            return self.released(Judged::not_verified());
        };
        match governed(self.needs.govern, repo, tool, args, &holding) {
            Governed { scan: Printed::Document(Some(document)), applied } => {
                let judged = Judged { verdict: scan_verdict(Some(&document)), document: Some(document) };
                Answer { applied: Some(applied), ..self.released(judged) }
            }
            Governed { scan: Printed::Unrepresentable, .. } => self.forgotten(),
            Governed { scan: Printed::Document(None), .. } => self.released(Judged::not_verified()),
        }
    }

    /// Run a command line into a buffer and judge the document it printed, none for a document
    /// saw could not carry.
    fn judged(&self, run: CommandRun, line: Option<Parsed>, verdict_of: fn(Option<&Document>) -> String) -> Option<Judged> {
        let Some(line) = line else { return Some(Judged::not_verified()) };
        let mut printed = Vec::new();
        if catch_unwind(AssertUnwindSafe(|| run(&line, &mut printed))).is_err() {
            return Some(Judged::not_verified());
        }
        match Printed::read(&printed) {
            Printed::Document(document) => Some(Judged { verdict: verdict_of(document.as_ref()), document }),
            Printed::Unrepresentable => None,
        }
    }

    /// Name the release on an answer.
    fn released(&self, judged: Judged) -> Answer {
        let release = Some(self.needs.release.to_string()).filter(|release| !release.is_empty());
        Answer { verdict: judged.verdict, applied: None, document: judged.document, release }
    }

    /// Forget every remembered answer and give the answer for a document saw could not carry.
    fn forgotten(&mut self) -> Answer {
        self.remembered.clear();
        self.audit = None;
        Answer::missing()
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        for reason in self.sandbox.scratch().release() {
            eprintln!("saw: left behind {reason}");
        }
    }
}

/// Read a `saw` command line, none for one saw refuses.
fn command_line(words: &[&str]) -> Option<Parsed> {
    let words: Vec<String> = words.iter().map(|word| word.to_string()).collect();
    match arguments::parse(&commands::root(), &words) {
        Ok(Outcome::Run(parsed)) => Some(parsed),
        _ => None,
    }
}
