//! The engine's own scan as `saw fix` reads it: a folder's findings and the live checkout read.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use saw_detect::matchers::git_exec_surface::GitExecSurfaceMatcher;
use saw_detect::signatures::Signature;
use saw_engine::judge::Judgement;
use saw_engine::planner::{LocalPlanner, PlannedTarget, TargetKind};
use saw_engine::policy::{Coverage, JudgedRepository, Policy, ScanOptions};
use saw_git::{Git, Pass};
use saw_platform::files::{LocalDisk, path_of_text};
use saw_engine::scan::{LocalRun, ScanSession};
use saw_model::finding::{Confidence, Finding};
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::remediation::LoaderFingerprints;
use crate::remediation::changes::GitignoreMarkers;
use crate::remediation::git_settings::SettingsTaker;
use crate::remediation::live::{CheckoutRead, CheckoutScan};
use crate::remediation::oracle::payload_matchers;
use crate::remediator::{ScanJudge, settings_matcher};

/// What one scan of a folder found, and the gaps it left.
#[derive(Debug, Clone, Default)]
pub struct FolderScan {
    pub findings: Vec<Finding>,
    pub advisories: Vec<Finding>,
    pub error: Option<String>,
    pub merges_left_unchecked: String,
    /// The names of the folders the operator's `exclude_dirs` kept out of the scan.
    pub left_out: Vec<String>,
}

impl FolderScan {
    /// The findings some text on the disk gives, the only ones a change on disk may act on.
    pub fn shown_on_disk(self) -> Vec<Finding> {
        self.findings.into_iter().filter(|finding| !finding.only_in_git).collect()
    }

    /// Tell whether the scan left a gap besides the merges it did not check.
    pub fn error_besides_unchecked_merges(&self) -> bool {
        self.error.as_deref().is_some_and(|gaps| gaps.split("; ").any(|gap| gap != self.merges_left_unchecked))
    }

    /// The findings that block the fix: the confirmed ones.
    pub fn confirmed(&self) -> Vec<Finding> {
        self.findings.iter().filter(|finding| finding.confidence == Confidence::Confirmed).cloned().collect()
    }

    /// The findings to review by hand: the heuristic ones.
    pub fn suspicious(&self) -> Vec<Finding> {
        self.findings.iter().filter(|finding| finding.confidence == Confidence::Heuristic).cloned().collect()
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
        let pass = Pass::default();
        let planner = LocalPlanner::new(self.run.git, Some(&pass), self.run.home.clone(), self.run.options);
        let kind = if planner.is_a_repository(root) { TargetKind::Repository } else { TargetKind::Directory };
        FolderScan::from(&self.run.judged(&PlannedTarget::whole(root.to_path_buf(), kind), &display.into()))
    }

    /// Scan every file of one folder of a repository, each named from the repository, but a git store below it when the scan leaves those out.
    fn folder_whole(&self, repo: &Path, folder: &SurrogateText, display: &str) -> FolderScan {
        let Some(within) = path_of_text(folder) else { return FolderScan::unread("the folder could not be read") };
        let in_a_store = within.components().any(|part| part.as_os_str() == ".git");
        let run = self.run.judging_repository(JudgedRepository::Around(repo));
        let left_out: BTreeSet<String> = run.options.exclude_dirs.iter().filter(|name| *name == ".git" && !in_a_store).cloned().collect();
        let options = ScanOptions { exclude_dirs: left_out, exclude_dirs_named: true, ..run.options.clone() };
        let signatures = payload_matchers(run.signatures);
        let whole = LocalRun { options: &options, signatures: &signatures, own: None, ..run };
        let target = PlannedTarget { within: Some(within), ..PlannedTarget::whole(repo.to_path_buf(), TargetKind::Directory) };
        let judged = whole.judged(&target, &display.into());
        if judged.held_nothing_to_read() { FolderScan::default() } else { FolderScan::from(&judged) }
    }

    /// Give the committed files among some that lie in no folder the operator's settings leave out.
    pub fn read_among(&self, files: impl IntoIterator<Item = PathBuf>) -> Vec<PathBuf> {
        Coverage::committed_and_read(self.run.options, files)
    }

    /// Scan a planned target under the name its report shows.
    pub fn planned(&self, target: &PlannedTarget, display: &str) -> FolderScan {
        FolderScan::from(&self.run.judged(target, &display.into()))
    }
}

impl From<&Judgement> for FolderScan {
    fn from(judged: &Judgement) -> FolderScan {
        FolderScan {
            findings: judged.findings().to_vec(),
            advisories: judged.advisories().to_vec(),
            error: judged.error(),
            merges_left_unchecked: judged.merges_left_unchecked().unwrap_or_default().to_string(),
            left_out: judged.coverage().left_out.clone(),
        }
    }
}

impl CheckoutScan for EngineReads<'_> {
    fn read(&self, repo: &Path, within: Option<&SurrogateText>) -> CheckoutRead {
        let display = repo.display().to_string();
        let scanned = match within {
            None => self.folder(repo, &display),
            Some(folder) => self.folder_whole(repo, folder, &display),
        };
        CheckoutRead { unread: scanned.error_besides_unchecked_merges(), suspicious: scanned.suspicious(), findings: scanned.shown_on_disk() }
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
