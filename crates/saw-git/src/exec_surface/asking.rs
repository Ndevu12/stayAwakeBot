//! Asks git which configuration files it reads for a repository view, which hooks folder that
//! configuration names, and which paths its index records as submodules.

use std::path::{Path, PathBuf};

use super::config::Reader;
use saw_platform::files::python_paths::path_of_points;
use saw_platform::sandbox::paths::tidy;
use saw_utils::encodings::surrogate_escape::decoded;
use saw_platform::programs::Finished;
use crate::{Context, Request};

const REPOSITORY_SCOPES: &[&[u8]] = &[b"local", b"worktree"];
const HOOKS_PATH: &[u8] = b"core.hookspath";

/// What git reports it reads for one repository view: the files of the repository's own scopes in
/// git's reading order, the `core.hooksPath` values those scopes set, expanded by git, the working
/// tree git runs hooks in, and whether git runs in the repository at all.
#[derive(Debug, Clone, Default)]
pub struct RepositorySettings {
    pub files: Vec<PathBuf>,
    pub hooks_paths: Vec<PathBuf>,
    pub toplevel: Option<PathBuf>,
    pub git_runs_here: bool,
}

/// Turn the bytes git printed for a path into the path, as `os.fsdecode` reads them. Takes the
/// bytes. Returns the path, every byte kept.
fn exact_path(bytes: &[u8]) -> PathBuf {
    path_of_points(decoded(bytes).code_points())
}

/// Turn the bytes git printed for a path into the tidy path. Takes the bytes. Returns the path.
fn path_of(bytes: &[u8]) -> PathBuf {
    tidy(exact_path(bytes))
}

impl Reader<'_> {
    /// Run one read-only git command in a place. Takes the place and the arguments. Returns what
    /// git did, or none when it gave no answer.
    fn asked(&self, place: &Path, args: &[&str]) -> Option<Finished> {
        let request = Request::new(Context::Untrusted, Some(place), args);
        match self.pass {
            Some(pass) => self.git.run_in(pass, &request),
            None => self.git.run(&request),
        }
        .ok()
    }

    /// Run one read-only git command that must succeed. Takes the place and the arguments. Returns
    /// its standard output, or none.
    fn output_of(&self, place: &Path, args: &[&str]) -> Option<Vec<u8>> {
        self.asked(place, args).filter(Finished::succeeded).map(|done| done.stdout)
    }

    /// Ask git what it reads for the repository view at a place. Takes a working tree, or a git
    /// folder for a repository with none. Returns the answer, one that says git runs nothing when git
    /// refuses the repository, or none when git did not give one.
    pub fn repository_settings(&self, place: &Path) -> Option<RepositorySettings> {
        let toplevel = match self.output_of(place, &["rev-parse", "--is-bare-repository", "--show-toplevel"]) {
            Some(state) => state.split(|b| *b == b'\n').nth(1).filter(|line| !line.is_empty()).map(path_of),
            None => {
                let bare = self.asked(place, &["rev-parse", "--is-bare-repository"])?;
                if !bare.succeeded() {
                    return Some(RepositorySettings::default());
                }
                None
            }
        };
        let listed = self.output_of(place, &["config", "--list", "--show-origin", "--show-scope", "-z"])?;
        let mut files: Vec<PathBuf> = Vec::new();
        let mut sets_hooks_path = false;
        let fields: Vec<&[u8]> = listed.split(|b| *b == 0).collect();
        for field in fields.chunks_exact(3) {
            let (scope, origin, entry) = (field[0], field[1], field[2]);
            let Some(origin) = origin.strip_prefix(b"file:").filter(|_| REPOSITORY_SCOPES.contains(&scope)) else { continue };
            let path = path_of(origin);
            let file = if path.has_root() { path } else { place.join(path) };
            if !files.contains(&file) {
                files.push(file);
            }
            let key = entry.split(|b| *b == b'\n').next().unwrap_or_default();
            sets_hooks_path = sets_hooks_path || key.to_ascii_lowercase() == HOOKS_PATH;
        }
        let mut hooks_paths = Vec::new();
        if sets_hooks_path {
            let expanded = match self.output_of(place, &["config", "--type=path", "--show-scope", "-z", "--get-all", "core.hookspath"]) {
                Some(expanded) => expanded,
                None => {
                    let unset = self.asked(place, &["config", "--type=path", "--get-all", "core.hookspath"])?;
                    if unset.code != Some(1) {
                        return None;
                    }
                    Vec::new()
                }
            };
            let parts: Vec<&[u8]> = expanded.split(|b| *b == 0).collect();
            hooks_paths = parts
                .chunks_exact(2)
                .filter(|pair| REPOSITORY_SCOPES.contains(&pair[0]))
                .map(|pair| exact_path(pair[1]))
                .collect();
        }
        Some(RepositorySettings { files, hooks_paths, toplevel, git_runs_here: true })
    }

    /// Ask git which paths its index records as submodules. Takes a working tree. Returns the paths,
    /// relative to it, or none when git did not answer.
    pub fn gitlinks(&self, place: &Path) -> Option<Vec<PathBuf>> {
        let listed = self.output_of(place, &["ls-files", "--stage", "-z"])?;
        let found = listed
            .split(|b| *b == 0)
            .filter_map(|record| {
                let tab = record.iter().position(|b| *b == b'\t')?;
                record[..tab].starts_with(b"160000 ").then(|| exact_path(&record[tab + 1..]))
            })
            .collect();
        Some(found)
    }
}
