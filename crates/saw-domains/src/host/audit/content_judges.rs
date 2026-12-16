//! The content answers the audit's checks take from the rest of saw: staging kits, what `saw harden`
//! set aside, the folder content check `--verify` asks, and the package audit of the global tree.

use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use saw_detect::dependencies::advisories::iso_time::Now;
use saw_detect::matchers::Matcher;
use saw_detect::signatures::Signatures;
use saw_platform::env::Environment;
use saw_platform::host_denial;

use super::advisory_stores::advisory_stores;
use crate::host::global_install_tree::GlobalTreeParts;
use crate::host::host_artifacts::{ArtifactJudges, FolderScan};
use crate::host::staging_kit::{being_removed, held_aside, holds_a_kit};
use crate::host::verify_folder::FolderVerifier;

/// The answers the host drop-files check takes on this machine.
pub struct ContentJudgesHere<'a> {
    pub env: &'a Environment,
    pub verifier: Option<&'a FolderVerifier<'a>>,
}

impl ArtifactJudges for ContentJudgesHere<'_> {
    fn held_by_us(&self, location: &Path) -> bool {
        host_denial::held_by_us(location, self.env)
    }

    fn holds_a_kit(&self, folder: &Path) -> io::Result<bool> {
        holds_a_kit(folder).map_err(io::Error::other)
    }

    fn held_aside(&self, location: &Path) -> io::Result<Vec<PathBuf>> {
        held_aside(location)
    }

    fn being_removed(&self, location: &Path) -> io::Result<Vec<PathBuf>> {
        being_removed(location)
    }

    fn scan_folder(&self, folder: &Path) -> Result<FolderScan, String> {
        let verifier = self.verifier.ok_or("no content check was asked for")?;
        Ok(FolderScan::from(&verifier.verify(folder)))
    }
}

/// The advisory database the global install tree's package audit reads, and where its warnings go.
pub struct GlobalTree {
    pub advisories: PathBuf,
    pub now: Now,
    pub warn: Rc<dyn Fn(&str)>,
}

impl GlobalTree {
    /// Build the package audit that reads only the global install tree.
    #[cfg(unix)]
    pub fn audit(&self, signatures: &Signatures, home: &Path) -> Box<dyn Matcher> {
        use crate::host::global_install_tree::global_tree_audit;
        use saw_engine::examiner::registry::corroborators;
        let stores = advisory_stores(self.advisories.clone(), self.now, Rc::clone(&self.warn));
        Box::new(global_tree_audit(corroborators(), signatures, stores, saw_platform::files::path_text(home)))
    }

    /// Stand where the package audit would be: this build reads installed packages on Unix only.
    #[cfg(not(unix))]
    pub fn audit(&self, _signatures: &Signatures, _home: &Path) -> Box<dyn Matcher> {
        let _ = (advisory_stores, &self.advisories);
        Box::new(not_on_this_system::NoPackageAudit)
    }

    /// Gather what the global install tree check asks.
    pub fn parts<'p>(&self, audit: &'p dyn Matcher, signatures: &'p Signatures, held_by_us: &'p dyn Fn(&Path) -> bool) -> GlobalTreeParts<'p> {
        GlobalTreeParts { audit, signatures, held_by_us }
    }
}

#[cfg(not(unix))]
mod not_on_this_system {
    use saw_detect::matchers::{MatchedFinding, Matcher, MatcherError, Target};
    use saw_detect::signatures::Signature;

    /// The package audit on a system this build cannot read installed packages on.
    pub struct NoPackageAudit;

    impl Matcher for NoPackageAudit {
        fn handles(&self) -> &'static str {
            "installed-package-audit"
        }

        fn partitionable(&self) -> bool {
            false
        }

        fn scan(&self, _target: &dyn Target, _signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
            Err(MatcherError::Unscannable("installed packages could not be checked on this system".to_string()))
        }
    }
}
