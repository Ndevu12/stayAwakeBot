//! Audits one install: picks the lockfiles its packages are read against, then checks each
//! package against the advisories, those lockfiles, its install-time scripts and its files.

use std::collections::HashMap;

use saw_platform::files::path_text;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::Pattern;

use crate::dependencies::advisories::store::AdvisoryStore;
use crate::dependencies::installed::{InstalledTree, Installation};
use crate::dependencies::purl::Purl;
use crate::dependencies::resolvers::Resolver;
use crate::matchers::dependency_audit::errors::{from_lockfile, from_raised, from_version};
use crate::matchers::{MatcherError, Target, name_files_read};
use crate::signatures::Signature;
use saw_model::finding::Finding;

use super::bundling::bundling_parent;
use super::findings::{ghost, malicious};
use super::lifecycle::lifecycle_hook;
use super::loader_sweep::LoaderSweep;
use super::lock_root::LockRoot;
use super::lockfiles::{Lockfiles, is_empty};

/// What every install of one scan is checked with.
pub(super) struct Checks<'a> {
    pub target: &'a dyn Target,
    pub resolvers: &'a [&'a dyn Resolver],
    pub owner_lockfiles: &'a [String],
    pub home: &'a SurrogateText,
    pub store: &'a mut AdvisoryStore,
    pub ghost_signature: Option<&'a Signature>,
    pub hook: Option<(&'a Signature, &'a [(String, Pattern)])>,
    pub sweep: Option<LoaderSweep<'a>>,
}

impl Checks<'_> {
    /// Read the lockfiles an install's packages are read against: the project's own when the
    /// install is a link to another project that has some, else this folder's. Takes the tree and
    /// the install. Returns them with the other project when its lockfiles are the ones read, or
    /// the error main raises reading one.
    fn lockfiles_for(&self, tree: &dyn InstalledTree, installation: &Installation) -> Result<(Lockfiles, Option<SurrogateText>), MatcherError> {
        if installation.packages.is_empty() || !tree.ghost_reconcilable() {
            return Ok((Lockfiles::default(), installation.owner.as_deref().map(path_text)));
        }
        let read = |target: &dyn Target| Lockfiles::read(self.resolvers, tree.ecosystem(), target).map_err(from_lockfile);
        let Some(owner) = installation.owner.as_deref() else { return Ok((read(self.target)?, None)) };
        let folder = installation.folder.clone().unwrap_or(SurrogateText::Text(".".to_string()));
        let own = read(&LockRoot::of(owner, &folder, self.owner_lockfiles))?;
        if own.lists_any() { Ok((own, Some(path_text(owner)))) } else { Ok((read(self.target)?, None)) }
    }

    /// Check every package of one install. Takes the tree and the install. Returns the findings in
    /// main's order, or why the check stopped.
    pub(super) fn audit(&mut self, tree: &dyn InstalledTree, installation: &Installation) -> Result<Vec<Finding>, MatcherError> {
        let (locked, place) = self.lockfiles_for(tree, installation)?;
        let by_path: HashMap<Vec<u32>, _> = installation.packages.iter().map(|package| (package.path.code_points(), package)).collect();
        let mut findings = Vec::new();
        for package in &installation.packages {
            let folder = installation.folder.clone().unwrap_or_else(|| tree.install_folder(&package.path)).code_points();
            let advisory = match package.version.as_ref().filter(|version| !is_empty(version)) {
                Some(version) if !self.store.is_empty().map_err(from_raised)? => {
                    self.store.advisory_for(&Purl::new(tree.ecosystem(), package.name.clone(), version.clone())).map_err(from_version)?
                }
                _ => None,
            };
            if let Some(advisory) = advisory {
                findings.push(malicious(&advisory, package)?);
            } else if tree.ghost_reconcilable()
                && !locked.lists(package, &folder)
                && !locked.bundled_in(bundling_parent(package, &by_path), &package.name, &folder)
                && let Some(signature) = self.ghost_signature
            {
                let mut found = ghost(signature, package, locked.versions_of(package, &folder).as_ref(), place.as_ref(), self.home);
                if place.is_none() {
                    name_files_read(&mut found, locked.in_or_above(&folder));
                }
                findings.push(found);
            }
            if let Some((signature, patterns)) = self.hook
                && !patterns.is_empty()
                && package.hooks.is_some()
                && let Some(found) = lifecycle_hook(signature, patterns, package)?
            {
                findings.push(found);
            }
            if let Some(sweep) = self.sweep.as_mut()
                && let Some(found) = sweep.sweep(tree, package)?
            {
                findings.push(found);
            }
        }
        Ok(findings)
    }
}

