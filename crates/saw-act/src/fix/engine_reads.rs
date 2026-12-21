//! The engine's own scan as `saw fix` reads it: a folder's findings, one file's content judged, and the live checkout read.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use saw_detect::matchers::git_exec_surface::{GitExecSurfaceMatcher, SawsOwnHooks};
use saw_detect::obfuscation::analyze_file;
use saw_detect::signatures::Signature;
use saw_engine::examiner::registry::corroborators;
use saw_engine::policy::Policy;
use saw_git::Git;
use saw_git::hook_scripts::{claims_to_be_saws, is_exactly_saws};
use saw_platform::files::LocalDisk;
use saw_engine::scan::LocalRun;
use saw_model::finding::{Confidence, Finding};
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::remediation::LoaderFingerprints;
use crate::remediation::changes::GitignoreMarkers;
use crate::remediation::git_settings::SettingsTaker;
use crate::remediation::live::{CheckoutRead, CheckoutScan};
use crate::remediation::oracle::{ContentJudge, MATERIALIZE_ERROR, SCAN_ERROR, payload_matchers};

/// What one scan of a folder found, and the gaps it left.
#[derive(Debug, Clone, Default)]
pub struct FolderScan {
    pub findings: Vec<Finding>,
    pub advisories: Vec<Finding>,
    pub error: Option<String>,
    pub merges_left_unchecked: String,
}

impl FolderScan {
    /// Tell whether the scan left a gap besides the merges it did not check.
    pub fn error_besides_unchecked_merges(&self) -> bool {
        self.error.as_deref().is_some_and(|gaps| gaps.split("; ").any(|gap| gap != self.merges_left_unchecked))
    }

    /// The findings that block the fix: the confirmed ones.
    pub fn confirmed(&self) -> Vec<Finding> {
        self.findings.iter().filter(|finding| finding.confidence == Confidence::Confirmed).cloned().collect()
    }

    fn unread(why: &str) -> FolderScan {
        FolderScan { error: Some(why.to_string()), ..FolderScan::default() }
    }
}

/// Scans folders and file content through the engine's own local scan.
pub struct EngineReads<'a> {
    pub run: &'a LocalRun<'a>,
    pub scratch: &'a Scratch,
    payload_ids: BTreeSet<String>,
}

impl<'a> EngineReads<'a> {
    /// Read through the run, a file's own content judged by the signatures of the matchers that read one file.
    pub fn new(run: &'a LocalRun<'a>, scratch: &'a Scratch, policy: &Policy) -> EngineReads<'a> {
        let payload_ids = payload_matchers(policy.signatures()).every_signature().into_iter().map(Signature::id).collect();
        EngineReads { run, scratch, payload_ids }
    }
}

impl EngineReads<'_> {
    /// Scan a folder under the name its report shows.
    pub fn folder(&self, root: &Path, display: &str) -> FolderScan {
        let Ok(plan) = self.run.plan(&[root.display().to_string()]) else { return FolderScan::unread("the folder could not be planned") };
        let Some(target) = plan.targets.first() else { return FolderScan::unread("the folder could not be read") };
        let judged = self.run.judged(target, display);
        FolderScan {
            findings: judged.findings().to_vec(),
            advisories: judged.advisories().to_vec(),
            error: judged.error(),
            merges_left_unchecked: judged.merges_left_unchecked().unwrap_or_default().to_string(),
        }
    }
}

impl CheckoutScan for EngineReads<'_> {
    fn read(&self, repo: &Path, within: Option<&SurrogateText>) -> CheckoutRead {
        let Some(folder) = within else {
            let scanned = self.folder(repo, &repo.display().to_string());
            return CheckoutRead { unread: scanned.error.is_some(), findings: scanned.findings };
        };
        let prefix = folder.with_surrogates_replaced();
        let scanned = self.folder(&repo.join(&prefix), &repo.display().to_string());
        let findings = scanned
            .findings
            .into_iter()
            .map(|mut finding| {
                finding.path = SurrogateText::from(format!("{}/{}", prefix.trim_end_matches('/'), finding.path.with_surrogates_replaced()));
                finding
            })
            .collect();
        CheckoutRead { findings, unread: scanned.error.is_some() }
    }
}

impl ContentJudge for EngineReads<'_> {
    fn confirms(&self, content: &[u8], path: &str, is_symlink: bool) -> Option<String> {
        if is_symlink {
            return None;
        }
        let Ok(folder) = self.scratch.new_dir("a file judged on its own", None) else { return Some(MATERIALIZE_ERROR.to_string()) };
        let name = Path::new(path).file_name().map_or_else(|| "file".into(), |name| name.to_os_string());
        if fs::write(folder.join(&name), content).is_err() {
            return Some(MATERIALIZE_ERROR.to_string());
        }
        let scanned = self.folder(&folder, path);
        let _ = fs::remove_dir_all(&folder);
        if scanned.error_besides_unchecked_merges() {
            return Some(SCAN_ERROR.to_string());
        }
        scanned.confirmed().into_iter().find(|finding| self.payload_ids.contains(&finding.signature_id)).map(|finding| finding.signature_id)
    }
}

/// The gitignore markers and loader fingerprints a fix reads from the policy's signatures, or why they could not be built.
pub fn signature_parts(policy: &Policy) -> Result<(GitignoreMarkers, LoaderFingerprints), String> {
    let every: Vec<_> = policy.signatures().every_signature().into_iter().cloned().collect();
    let markers = GitignoreMarkers::new(&every).map_err(|error| format!("{error:?}"))?;
    let fingerprints = LoaderFingerprints::new(&every).map_err(|error| format!("{error:?}"))?;
    Ok((markers, fingerprints))
}

/// What taking payload settings out of a checkout grades with: the matcher of what git runs, every signature, and the disk.
pub struct SettingsParts {
    matcher: GitExecSurfaceMatcher,
    every: Vec<Signature>,
    disk: LocalDisk,
}

impl SettingsParts {
    /// Build the grading from the policy's signatures, the home folder read through the disk.
    pub fn new(policy: &Policy, home: &Path) -> SettingsParts {
        let every: Vec<Signature> = policy.signatures().every_signature().into_iter().cloned().collect();
        let hooks = SawsOwnHooks { claims_to_be_saws: Box::new(|script| Ok(claims_to_be_saws(script).unwrap_or(true))), is_exactly_saws: Box::new(|script| Ok(is_exactly_saws(script).unwrap_or(true))) };
        let matcher = GitExecSurfaceMatcher::new(corroborators(), every.clone(), hooks, Box::new(analyze_file));
        SettingsParts { matcher, every, disk: LocalDisk::new(home.to_path_buf()) }
    }

    /// The taker that removes payload settings with this grading.
    pub fn taker<'a>(&'a self, git: &'a Git, max_file_bytes: u64) -> SettingsTaker<'a> {
        SettingsTaker { git, pass: None, matcher: &self.matcher, every_signature: &self.every, disk: &self.disk, max_file_bytes }
    }
}
