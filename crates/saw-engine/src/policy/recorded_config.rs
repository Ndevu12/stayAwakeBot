//! Leaves out the config saw's hooks were installed with where a run judges the repository that holds it.

use std::cell::OnceCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use saw_git::Git;
use saw_git::holds_a_file::{folder_or_its_repository_holds, repositories_holding, repository_around};
use saw_git::origin::{names_of_remotes, origin_slug};
use saw_git::write::checkouts::checkouts;
use saw_platform::sandbox::paths::real_path;

use super::config_file::UnknownKeys;
use super::policy_bytes::{PolicyBytes, SignatureBytes};
use super::{PolicyRequest, Resolution, bytes_of, resolve};

/// What the resolver answers for a run that judges some folders.
pub struct ResolvedForFolders {
    pub resolution: Resolution,
    /// The config, or the signatures file it names, that one of the folders or its repository holds. The policy is then saw's own defaults.
    pub held: Option<PathBuf>,
}

/// Resolve the policy of a run that judges some folders under the config saw's hooks were installed with, `recorded`, which the
/// request names. It is left out when a folder or its repository holds it or its signatures file.
pub fn resolve_for_folders(request: &PolicyRequest, recorded: &Path, judged: &[PathBuf]) -> ResolvedForFolders {
    resolve_unless_held(request, recorded, &|file| judged.iter().any(|folder| folder_or_its_repository_holds(folder, file)))
}

/// Resolve the policy under a recorded config as `resolve_for_folders` does, `holds` telling whether the repository judged holds a file.
pub fn resolve_unless_held(request: &PolicyRequest, recorded: &Path, holds: &dyn Fn(&Path) -> bool) -> ResolvedForFolders {
    let left_out = |file: PathBuf| {
        let defaults = resolve(&PolicyRequest { named_config: None, installed_with: None, ..request.clone() });
        ResolvedForFolders { resolution: Resolution { notices: Vec::new(), ..defaults }, held: Some(file) }
    };
    let config = request.working_folder.join(recorded);
    if holds(&config) {
        return left_out(config);
    }
    let mut notices = Vec::new();
    let bytes = bytes_of(request, UnknownKeys::Told, &mut notices);
    if let Some(signatures) = bytes.as_ref().and_then(|bytes| bytes.signatures_named()).filter(|file| holds(file)) {
        return left_out(signatures);
    }
    let policy = bytes.and_then(|bytes| bytes.built(&mut notices, SignatureBytes::ReadFromDisk));
    ResolvedForFolders { resolution: Resolution { notices, policy }, held: None }
}

/// A repository a run judges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JudgedRepository<'a> {
    /// The repository around a folder.
    Around(&'a Path),
    /// The GitHub repository, `owner/name`, that saw cloned.
    OnGithub(&'a str),
}

/// The config saw's hooks were installed with, and the signatures file it names.
#[derive(Debug, Clone)]
pub struct RecordedFiles {
    files: Vec<PathBuf>,
    /// The GitHub repositories each file lies in a checkout of.
    checkouts_of: OnceCell<Vec<Vec<String>>>,
}

impl RecordedFiles {
    /// Tell whether the run read no such config.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Name the one a repository holds, or one the operator's own checkout of a GitHub repository holds. None for a folder in no repository.
    pub fn held_by(&self, judged: JudgedRepository<'_>, git: &Git) -> Option<&Path> {
        if self.is_empty() {
            return None;
        }
        let held = match judged {
            JudgedRepository::Around(folder) => {
                repository_around(folder)?;
                self.files.iter().position(|file| folder_or_its_repository_holds(folder, file))
            }
            JudgedRepository::OnGithub(slug) => {
                let checkouts_of = self.checkouts_of.get_or_init(|| self.files.iter().map(|file| names_around(file, git)).collect());
                checkouts_of.iter().position(|slugs| slugs.iter().any(|named| named.eq_ignore_ascii_case(slug)))
            }
        };
        held.map(|at| self.files[at].as_path())
    }

    /// List the folder of each repository that holds one, and of its other worktrees.
    pub fn folders_holding(&self, git: &Git) -> Vec<PathBuf> {
        let mut found: Vec<PathBuf> = Vec::new();
        for repository in self.files.iter().flat_map(|file| repositories_holding(file)) {
            let others = checkouts(git, &repository).unwrap_or_default();
            let others = others.into_iter().map(|(checkout, _)| real_path(&checkout.git_dir.join(checkout.worktree)));
            for folder in std::iter::once(repository).chain(others) {
                if !found.contains(&folder) {
                    found.push(folder);
                }
            }
        }
        found
    }
}

/// List the names, `owner/name`, of the remotes of each repository that holds a file.
fn names_around(file: &Path, git: &Git) -> Vec<String> {
    repositories_holding(file).iter().flat_map(|repository| origin_slug(git, repository).into_iter().chain(names_of_remotes(git, repository))).collect()
}

impl PolicyBytes {
    /// Name the config saw's hooks were installed with and the signatures file it names, none for a config named
    /// on the command line.
    pub fn recorded_files(&self) -> RecordedFiles {
        let config = self.config.as_ref().filter(|_| self.recorded);
        let files = config.into_iter().flat_map(|config| [Some(config.path.clone()), self.signatures_named()]).flatten().collect();
        RecordedFiles { files, checkouts_of: OnceCell::new() }
    }

    /// Give how many commits to fetch of a GitHub repository: saw's own count for one whose checkout holds the config.
    pub fn clone_depths(&self, slugs: &[String], chosen: i64, git: &Git) -> HashMap<String, i64> {
        let (recorded, own) = (self.recorded_files(), OnceCell::new());
        let of_saw = || *own.get_or_init(|| self.without_the_config().policy().map_or(chosen, |own| own.options().remote_clone_depth));
        slugs.iter().map(|slug| (slug.clone(), recorded.held_by(JudgedRepository::OnGithub(slug), git).map_or(chosen, |_| of_saw()))).collect()
    }

    /// Give the bytes of saw's own policy, the switches kept.
    pub fn without_the_config(&self) -> PolicyBytes {
        PolicyBytes { config: None, recorded: false, signatures: None, ..self.clone() }
    }
}

/// Say that the recorded config is not in use for a repository, and how to name one that is.
pub fn left_out_notice(repository: &str, file: &str) -> String {
    format!(
        "\u{26a0} the config your hooks were installed with is inside {repository} or one it is a submodule of ({file}), so your allowlist and settings are not in use for it.\n  Name a copy kept elsewhere: saw hook install -c <your config>"
    )
}
