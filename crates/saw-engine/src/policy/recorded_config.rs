//! Leaves out the config saw's hooks were installed with where a run judges the repository that holds it.

use std::path::{Path, PathBuf};

use saw_git::holds_a_file::folder_or_its_repository_holds;

use super::config_file::UnknownKeys;
use super::policy_bytes::SignatureBytes;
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
