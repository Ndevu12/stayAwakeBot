//! The engine's own scan as `saw fix` reads it: a folder's findings and the live checkout read.

use std::path::Path;

use saw_detect::matchers::git_exec_surface::GitExecSurfaceMatcher;
use saw_detect::signatures::Signature;
use saw_engine::judge::Judgement;
use saw_engine::planner::PlannedTarget;
use saw_engine::policy::Policy;
use saw_git::Git;
use saw_platform::files::LocalDisk;
use saw_engine::scan::{LocalRun, ScanSession};
use saw_model::finding::{Confidence, Finding};
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::remediation::LoaderFingerprints;
use crate::remediation::changes::GitignoreMarkers;
use crate::remediation::git_settings::SettingsTaker;
use crate::remediation::live::{CheckoutRead, CheckoutScan};
use crate::remediator::{ScanJudge, settings_matcher};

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

/// Scans folders through the engine's own local scan.
pub struct EngineReads<'a> {
    pub run: &'a LocalRun<'a>,
}

impl EngineReads<'_> {
    /// Scan a folder under the name its report shows.
    pub fn folder(&self, root: &Path, display: &str) -> FolderScan {
        let Ok(plan) = self.run.plan(&[root.display().to_string()]) else { return FolderScan::unread("the folder could not be planned") };
        let Some(target) = plan.targets.first() else { return FolderScan::unread("the folder could not be read") };
        FolderScan::from(&self.run.judged(target, display))
    }

    /// Scan a planned target, such as a fix's copy read as its repository, under the name its report shows.
    pub fn planned(&self, target: &PlannedTarget, display: &str) -> FolderScan {
        FolderScan::from(&self.run.judged(target, display))
    }
}

impl From<&Judgement> for FolderScan {
    fn from(judged: &Judgement) -> FolderScan {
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
        let matcher = settings_matcher(&every);
        SettingsParts { matcher, every, disk: LocalDisk::new(home.to_path_buf()) }
    }

    /// The taker that removes payload settings with this grading.
    pub fn taker<'a>(&'a self, git: &'a Git, max_file_bytes: u64) -> SettingsTaker<'a> {
        SettingsTaker { git, pass: None, matcher: &self.matcher, every_signature: &self.every, disk: &self.disk, max_file_bytes }
    }
}

/// The engine's parts a real fix runs on: the judge of written content, the settings grading, and the policy's markers and fingerprints.
pub struct FixEngine<'a> {
    pub judge: ScanJudge<'a>,
    pub settings: SettingsParts,
    pub markers: GitignoreMarkers,
    pub fingerprints: LoaderFingerprints,
}

impl<'a> FixEngine<'a> {
    /// Build the parts from the session and its policy, or say why the policy's signatures could not be read.
    pub fn open(session: &'a ScanSession, policy: &'a Policy) -> Result<FixEngine<'a>, String> {
        let (markers, fingerprints) = signature_parts(policy)?;
        let settings = SettingsParts::new(policy, &session.home());
        Ok(FixEngine { judge: ScanJudge { session, policy }, settings, markers, fingerprints })
    }
}
