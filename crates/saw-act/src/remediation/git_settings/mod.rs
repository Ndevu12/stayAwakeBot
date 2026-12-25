//! Removes from a checkout the git settings and configured hooks that carry a known payload, and
//! names every confirmed one it leaves.

mod configured_hook;
mod keys;
mod read_by_git;
mod removal;
mod setting_value;

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use saw_detect::matchers::content::Corroborators;
use saw_detect::matchers::git_exec_surface::{
    GitExecSurfaceMatcher, GitExecView, RemovablePayloadCheck, Tier, evidence_of, removable_payload_check, shown_path,
};
use saw_detect::matchers::MatcherError;
use saw_detect::signatures::Signature;
use saw_git::exec_surface::read_exec_surface;
use saw_git::{Git, Pass};
use saw_model::finding::{Confidence, Finding};
use saw_platform::files::Disk;
use saw_utils::encodings::surrogate_text::SurrogateText;

use read_by_git::{ReadByGit, repository_of};
use removal::A_HOOKS_DIRECTORY_FILE;
pub use removal::SettingsRemoval;

/// The signature a confirmed finding of what git runs carries.
const PAYLOAD_SIGNATURE: &str = "git-exec-payload";

/// What taking payload settings out of a checkout needs: git, the grading and the signatures it grades with.
pub struct SettingsTaker<'a> {
    pub git: &'a Git,
    pub pass: Option<&'a Pass>,
    pub matcher: &'a GitExecSurfaceMatcher,
    pub every_signature: &'a [Signature],
    pub disk: &'a dyn Disk,
    pub max_file_bytes: u64,
}

/// The path and evidence a finding names.
type FindingKey = (SurrogateText, Option<SurrogateText>);

/// One run over a checkout: what it reads and checks against.
struct Acting<'r> {
    git: &'r Git,
    root: &'r Path,
    home: PathBuf,
    known: RemovablePayloadCheck,
    corroborators: &'r Corroborators,
    read_by_git: Option<&'r ReadByGit>,
    reported: &'r HashSet<FindingKey>,
}

impl Acting<'_> {
    /// Write a path the way a finding names it.
    fn shown(&self, path: &Path) -> String {
        shown_path(path, self.root, &self.home).with_surrogates_replaced()
    }

    /// Tell whether a value carries a known payload, a missing value read as empty.
    fn carries_payload(&self, value: Option<&str>) -> Result<bool, MatcherError> {
        Ok(self.known.reason(value.unwrap_or_default(), self.corroborators)?.is_some())
    }
}

impl SettingsTaker<'_> {
    /// Take out every git setting and configured hook a confirmed finding names that carries a known
    /// payload, and say what was taken out and what was left, every one unread when a check fails.
    pub fn take_out_payload_settings(&self, root: &Path, findings: &[Finding]) -> SettingsRemoval {
        let reported: HashSet<FindingKey> = findings
            .iter()
            .filter(|finding| finding.signature_id == PAYLOAD_SIGNATURE && finding.confidence == Confidence::Confirmed)
            .map(|finding| (finding.path.clone(), finding.evidence.clone()))
            .collect();
        let mut removal = SettingsRemoval::default();
        if reported.is_empty() {
            return removal;
        }
        if let Err(error) = self.take_out_reported(root, &reported, &mut removal) {
            removal.unread.extend(paths_of(reported.iter()));
            removal.left_reasons.push(format!("the payload in this repository's git settings could not be checked ({error})"));
        }
        removal
    }

    /// Take out what the reported findings name, and record each step in `removal`.
    fn take_out_reported(&self, root: &Path, reported: &HashSet<FindingKey>, removal: &mut SettingsRemoval) -> Result<(), MatcherError> {
        let Some(surface) = read_exec_surface(self.git, self.pass, root) else {
            removal.unread.extend(paths_of(reported.iter()));
            return Ok(());
        };
        let read_by_git = read_by_git::read_by_git(self.git, self.pass, root, &surface);
        let acting = Acting {
            git: self.git,
            root,
            home: self.disk.home(),
            known: removable_payload_check(self.every_signature)?,
            corroborators: self.matcher.corroborators(),
            read_by_git: read_by_git.as_ref(),
            reported,
        };
        let view = GitExecView { root: root.to_path_buf(), max_file_bytes: self.max_file_bytes, surface: surface.clone(), disk: self.disk };
        let (mut matched, mut hooks_handled) = (HashSet::new(), HashSet::new());
        for judgement in self.matcher.judge(&view, self.every_signature)? {
            let finding_key = (shown_path(&judgement.place, root, &acting.home), Some(evidence_of(&judgement)));
            if judgement.tier != Tier::Confirmed || !reported.contains(&finding_key) || matched.contains(&finding_key) {
                continue;
            }
            let shown = finding_key.0.with_surrogates_replaced();
            matched.insert(finding_key);
            if judgement.hook.is_some() {
                removal.record_left(&shown, &format!("the {} hook", judgement.subject), A_HOOKS_DIRECTORY_FILE);
                continue;
            }
            let Some(entry) = judgement.command.as_ref() else { continue };
            match keys::configured_hook_name(&entry.key) {
                None => acting.take_out_setting_value(entry, &shown, removal)?,
                Some(hook) => {
                    if hooks_handled.insert((repository_of(entry, read_by_git.as_ref()), hook.to_string())) {
                        acting.take_out_configured_hook(&surface.commands, entry, &shown, removal)?;
                    }
                }
            }
        }
        removal.absent.extend(paths_of(reported.iter().filter(|key| !matched.contains(*key))));
        Ok(())
    }
}

/// List the paths of findings, each once, in order.
fn paths_of<'k>(keys: impl Iterator<Item = &'k FindingKey>) -> Vec<String> {
    keys.map(|(path, _)| path.clone()).collect::<BTreeSet<_>>().iter().map(SurrogateText::with_surrogates_replaced).collect()
}
