//! What clearing a live checkout is given: the scan, the judge, the engine's parts and the operator's choices.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::remediation::changes::GitignoreMarkers;
use crate::remediation::git_settings::SettingsRemoval;
use crate::remediation::oracle::ContentJudge;
use crate::remediation::preserve::Checkout;

/// What one scan of the checkout, or of one folder of it read whole, found, and whether part went unread.
#[derive(Debug, Clone, Default)]
pub struct CheckoutRead {
    pub findings: Vec<Finding>,
    /// The heuristic findings, which a clean leaves for a person.
    pub suspicious: Vec<Finding>,
    pub unread: bool,
}

/// The scan a live clean runs: the repository with every signature, or one folder read whole for payloads only.
pub trait CheckoutScan {
    /// Scan the repository when `within` is None, else that folder of it read whole.
    fn read(&self, repo: &Path, within: Option<&SurrogateText>) -> CheckoutRead;
}

/// What clearing a checkout works with: git, the scan, the judge and the parts the engine provides.
pub struct LiveCheckout<'a> {
    pub checkout: Checkout<'a>,
    pub scan: &'a dyn CheckoutScan,
    pub judge: &'a dyn ContentJudge,
    pub markers: &'a GitignoreMarkers,
    pub exclude_dirs: &'a BTreeSet<String>,
    pub max_file_bytes: u64,
    pub take_settings: &'a dyn Fn(&[Finding]) -> SettingsRemoval,
    /// Restore the files of the operator's own the findings confirm from the clean version git proves, naming those restored.
    pub restore_own_files: &'a dyn Fn(&[Finding]) -> Vec<SurrogateText>,
    pub remove_kept_copies: &'a dyn Fn() -> (Vec<String>, Vec<String>),
    pub stamp: &'a str,
}

/// Names the known-malicious packages the operator chose to drop from the manifests.
pub type ChooseDependencies<'a> = &'a dyn Fn(&[Finding]) -> BTreeSet<SurrogateText>;

/// What the operator chose for this clean.
#[derive(Default)]
pub struct CheckoutChoices<'a> {
    pub keep: &'a [SurrogateText],
    pub lockfile_roots: &'a [PathBuf],
    pub base_confirmed: bool,
    pub remove_lockfiles: bool,
    pub choose_dependencies: Option<ChooseDependencies<'a>>,
}

