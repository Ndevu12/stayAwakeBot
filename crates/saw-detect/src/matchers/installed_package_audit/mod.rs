//! The installed-package audit: reads the packages installed under a scanned folder and reports a
//! known-malicious one, one its lockfiles do not account for, an install-time script that runs a
//! payload, a loader fingerprint in its files and a file changed since it was installed.

mod audit;
mod bundling;
mod findings;
mod lifecycle;
mod loader_sweep;
mod lock_root;
mod lockfiles;

use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::dependencies::installed::{InstalledTree, every_installed_tree};
use crate::dependencies::resolvers::{RESOLVERS, Resolver, normalized_pypi_name};
use crate::matchers::base::build_corroborated_loader_check;
use crate::matchers::content::Corroborators;
use crate::matchers::dependency_audit::StoreFactory;
use crate::matchers::dependency_audit::errors::from_raised;
use crate::matchers::{MatchedFinding, Matcher, MatcherError, Target};
use crate::signatures::Signature;

use audit::Checks;
use findings::tampered;
use lifecycle::confirmed_lifecycle_patterns;
use loader_sweep::LoaderSweep;

pub use lock_root::OWNER_LOCKFILES;

/// The most characters a deep scan reads from installed packages' files other than their entry
/// files, as main sets it.
pub const DEEP_SWEEP_BUDGET: i64 = 500_000_000;

/// The note a deep scan leaves when it could not read every installed package's files.
pub const NOT_CHECKED_IN_FULL: &str = "Some installed packages could not be checked in full, so they are not known to be clean.";

/// The matcher of the packages installed under a scanned folder.
pub struct InstalledPackageAuditMatcher {
    trees: Vec<Box<dyn InstalledTree>>,
    resolvers: Vec<&'static dyn Resolver>,
    store_factory: StoreFactory,
    corroborators: Corroborators,
    all_signatures: Vec<Signature>,
    home: SurrogateText,
    deep_sweep_budget: i64,
    owner_lockfiles: Vec<String>,
}

impl InstalledPackageAuditMatcher {
    /// Build the matcher with main's trees, lockfile readers and limits. Takes the corroborators,
    /// every signature, empty when none were given, the builder of the advisory store and the home
    /// folder a path under it is shown from. Returns the matcher.
    pub fn new(corroborators: Corroborators, all_signatures: Vec<Signature>, store_factory: StoreFactory, home: SurrogateText) -> InstalledPackageAuditMatcher {
        let normalize = Box::new(|name: &str| normalized_pypi_name(&SurrogateText::Text(name.to_string())).with_surrogates_replaced());
        InstalledPackageAuditMatcher {
            trees: every_installed_tree(normalize),
            resolvers: RESOLVERS.to_vec(),
            store_factory,
            corroborators,
            all_signatures,
            home,
            deep_sweep_budget: DEEP_SWEEP_BUDGET,
            owner_lockfiles: OWNER_LOCKFILES.iter().map(|name| (*name).to_string()).collect(),
        }
    }

    /// Read other installed trees. Takes them, in the order they are read. Returns the matcher.
    pub fn with_trees(mut self, trees: Vec<Box<dyn InstalledTree>>) -> InstalledPackageAuditMatcher {
        self.trees = trees;
        self
    }

    /// Read lockfiles with other readers. Takes them. Returns the matcher.
    pub fn with_resolvers(mut self, resolvers: Vec<&'static dyn Resolver>) -> InstalledPackageAuditMatcher {
        self.resolvers = resolvers;
        self
    }

    /// Set how many characters a deep scan reads from files other than entry files. Takes the
    /// count. Returns the matcher.
    pub fn with_deep_sweep_budget(mut self, budget: i64) -> InstalledPackageAuditMatcher {
        self.deep_sweep_budget = budget;
        self
    }

    /// Set the lockfile names read in the project a linked install belongs to. Takes them, in the
    /// order they are read. Returns the matcher.
    pub fn with_owner_lockfiles(mut self, names: Vec<String>) -> InstalledPackageAuditMatcher {
        self.owner_lockfiles = names;
        self
    }
}

impl Matcher for InstalledPackageAuditMatcher {
    fn handles(&self) -> &'static str {
        "installed-package-audit"
    }

    fn partitionable(&self) -> bool {
        false
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let Some(place) = target.installed_place() else { return Ok(Vec::new()) };
        let named = |id: &str| signatures.iter().rev().find(|signature| signature.id() == id);
        let every = if self.all_signatures.is_empty() { signatures } else { &self.all_signatures };
        let mut store = (self.store_factory)(every).map_err(from_raised)?;
        let (tamper_signature, hook_signature, entry_signature) = (named("tampered-installed-package"), named("installed-lifecycle-hook"), named("installed-entry-loader"));
        let hook_patterns = if hook_signature.is_some() { confirmed_lifecycle_patterns(&self.all_signatures)? } else { Vec::new() };
        let entry_check = match entry_signature {
            Some(_) if !self.all_signatures.is_empty() => Some(build_corroborated_loader_check(&self.all_signatures)?),
            _ => None,
        };
        let deep = target.deep_scan();
        let sweep = entry_signature.zip(entry_check.as_ref()).map(|(signature, check)| LoaderSweep {
            signature,
            check,
            corroborators: &self.corroborators,
            target,
            place,
            deep,
            budget: self.deep_sweep_budget,
            truncated: false,
        });
        let mut checks = Checks {
            target,
            resolvers: &self.resolvers,
            owner_lockfiles: &self.owner_lockfiles,
            home: &self.home,
            store: &mut store,
            ghost_signature: named("ghost-package"),
            hook: hook_signature.map(|signature| (signature, hook_patterns.as_slice())),
            sweep,
        };
        let mut findings = Vec::new();
        for tree in &self.trees {
            for installation in tree.installations(place).map_err(|error| MatcherError::Unscannable(error.to_string()))? {
                findings.extend(checks.audit(tree.as_ref(), &installation)?);
            }
            if let Some(signature) = tamper_signature {
                let files = tree.tampered(place).map_err(|error| MatcherError::Unscannable(error.to_string()))?;
                findings.extend(files.iter().map(|file| tampered(signature, file)));
            }
        }
        if deep && checks.sweep.is_some_and(|sweep| sweep.truncated) {
            target.record_coverage_note(NOT_CHECKED_IN_FULL.to_string());
        }
        Ok(findings.into_iter().map(|finding| MatchedFinding { finding, matched_text: None }).collect())
    }
}
