//! Matches symlinks that redirect a write into a sensitive place or lead out of the scanned
//! repository, from each link's own target and never from what lies behind it.

mod landings;

use std::collections::BTreeMap;
use std::path::Path;

pub use landings::{landings, normalised};

use crate::matchers::{FilePath, MatchedFinding, Matcher, MatcherError, Target, finding_of};
use crate::signatures::Signature;
use crate::write_sinks::{CONTROL_EXEC_LABEL, control_exec_sink, sink_label};
use saw_utils::patterns::PatternError;

/// One symlink a scan met on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkOnDisk {
    /// Its path, relative to the scanned folder.
    pub path: String,
    /// The target it names, `?` when it could not be read.
    pub target: String,
    /// Where the target resolves to.
    pub resolved: String,
    /// Whether it names a folder.
    pub names_folder: bool,
    /// Whether its name is one the scan leaves out.
    pub name_left_out: bool,
}

/// The symlinks of a scanned folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Links {
    /// The folder itself does not resolve.
    RootUnresolved,
    /// Links stored in a repository's objects: each path with the targets stored at it.
    Stored(BTreeMap<String, Vec<String>>),
    /// Links met on disk, in the order the scan met them.
    OnDisk {
        /// Where the folder resolves to.
        root: String,
        /// The paths the repository names for its hooks and settings.
        runs_from: Vec<String>,
        /// The links.
        links: Vec<LinkOnDisk>,
    },
}

/// Tells whether a resolved path lies inside a package manager's install cache. Takes the path.
/// Returns the answer.
pub type InDependencyCache = Box<dyn Fn(&str) -> bool + Send + Sync>;

/// The matcher of symlinks.
pub struct SymlinkMatcher {
    in_dependency_cache: InDependencyCache,
}

impl SymlinkMatcher {
    /// Build the matcher. Takes the check of whether a path lies in an install cache. Returns the
    /// matcher.
    pub fn new(in_dependency_cache: InDependencyCache) -> SymlinkMatcher {
        SymlinkMatcher { in_dependency_cache }
    }

    /// Grade a link on disk. Takes the link, the folder's resolved root, the two signatures and the
    /// paths git runs code from. Returns the finding it warrants, or why a search stopped.
    fn graded(
        &self,
        link: &LinkOnDisk,
        root: &str,
        redirect: Option<&Signature>,
        escape: Option<&Signature>,
        runs_from: &[String],
    ) -> Result<Option<MatchedFinding>, PatternError> {
        let LinkOnDisk { path, target, resolved, .. } = link;
        if let Some(redirect) = redirect
            && control_exec_sink(resolved, runs_from)
        {
            return Ok(Some(emit(redirect, path, format!("symlink → {target} redirects a write into {CONTROL_EXEC_LABEL}"))));
        }
        if Path::new(resolved).starts_with(root) {
            return Ok(None);
        }
        if let Some(redirect) = redirect
            && let Some(label) = sink_label(target, resolved)?
        {
            return Ok(Some(emit(redirect, path, format!("symlink → {target} redirects a write into {label}"))));
        }
        if let Some(escape) = escape.filter(|_| !link.name_left_out)
            && link.names_folder
            && !(self.in_dependency_cache)(resolved)
        {
            return Ok(Some(emit(escape, path, format!("symlink → {target} resolves outside the repo root (contents unscanned)"))));
        }
        Ok(None)
    }
}

/// Build a finding with words saw wrote. Takes the signature, the path and the evidence. Returns
/// the finding.
fn emit(signature: &Signature, path: &str, evidence: String) -> MatchedFinding {
    let mut finding = finding_of(signature, &FilePath::of_text(path));
    finding.evidence = Some(evidence.into());
    finding.vector = Some(signature.category());
    finding.composed_evidence = true;
    MatchedFinding { finding, matched_text: None }
}

/// Grade a stored link. Takes its path, the target it names, every stored link and the redirect
/// signature. Returns the finding it warrants, or why a search stopped.
fn stored_finding(
    path: &str,
    raw: &str,
    stored: &BTreeMap<String, Vec<String>>,
    redirect: &Signature,
) -> Result<Option<MatchedFinding>, PatternError> {
    let mut reaches_exec = false;
    for (landing, left) in landings(path, raw, stored) {
        if left && let Some(label) = sink_label(raw, &landing)? {
            return Ok(Some(emit(redirect, path, format!("symlink → {raw} redirects a write into {label}"))));
        }
        reaches_exec = reaches_exec || control_exec_sink(&landing, &[]);
    }
    Ok(reaches_exec.then(|| emit(redirect, path, format!("symlink → {raw} redirects a write into {CONTROL_EXEC_LABEL}"))))
}

impl Matcher for SymlinkMatcher {
    fn handles(&self) -> &'static str {
        "symlink"
    }

    fn partitionable(&self) -> bool {
        false
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let by_id = |id: &str| signatures.iter().rev().find(|signature| signature.id() == id);
        let redirect = by_id("symlink-write-redirect");
        let escape = by_id("symlink-escapes-repo");
        if redirect.is_none() && escape.is_none() {
            return Ok(Vec::new());
        }
        let mut findings = Vec::new();
        match target.links() {
            Links::RootUnresolved => {}
            Links::Stored(stored) => {
                let Some(redirect) = redirect else { return Ok(findings) };
                for (path, raws) in &stored {
                    for raw in raws {
                        findings.extend(stored_finding(path, raw, &stored, redirect)?);
                    }
                }
            }
            Links::OnDisk { root, runs_from, links } => {
                for link in &links {
                    findings.extend(self.graded(link, &root, redirect, escape, &runs_from)?);
                }
            }
        }
        Ok(findings)
    }
}
