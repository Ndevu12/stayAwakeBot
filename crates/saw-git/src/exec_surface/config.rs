//! Reads configuration files as data, following their includes, without running anything they name.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::env::Environment;

use saw_utils::characters::lowercase_text;

use super::places::{self, Identity, file_identity, normalised, parent, shown};
use super::reading::{ConfigEntry, Included, Reading};
use crate::calls::CONFIG_FILE_LIST;
use crate::{Git, GitError, Pass, Request, records};
use saw_platform::files::StandsIn;
use saw_platform::sandbox::paths::{real_path, tidy};

pub const MAX_INCLUDE_DEPTH: usize = 10;
pub const MAX_CONFIG_BYTES: u64 = 4 << 20;
const EXPANDED_BY_GIT: &[&str] = &["%(", ":("];

/// One configuration file's keys and values in file order, or the reason git listed none.
pub type Listed = Result<Vec<(String, Option<String>)>, String>;

/// Read one configuration file as data, without following its includes. Takes the git handle and
/// the file. Returns its key and value pairs in file order, none for an absent file, or the reason
/// git listed none.
pub fn list_config_file(git: &Git, path: &Path) -> Listed {
    if fs::symlink_metadata(path).is_err() {
        return Ok(Vec::new());
    }
    let found = fs::metadata(path).ok().filter(fs::Metadata::is_file).ok_or("not a regular file")?;
    if found.len() > MAX_CONFIG_BYTES {
        return Err("too large to read".into());
    }
    let whole = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut request = Request::new(None, CONFIG_FILE_LIST.call());
    request.settings_file = Some(&whole);
    let done = git.run(&request).map_err(|error| why_not_run(&error).to_string())?;
    if !done.succeeded() {
        return Err("git could not read it".into());
    }
    Ok(records(&done.stdout)
        .into_iter()
        .filter(|chunk| !chunk.is_empty())
        .map(|chunk| {
            let text = String::from_utf8_lossy(chunk);
            match text.split_once('\n') {
                Some((key, value)) => (key.to_string(), Some(value.to_string())),
                None => (text.into_owned(), None),
            }
        })
        .collect())
}

/// Say why git listed nothing.
fn why_not_run(error: &GitError) -> &'static str {
    match error {
        GitError::NoGit => "git is not installed",
        _ => "git could not be run",
    }
}

/// Tell whether a key pulls in another configuration file. Takes the key. Returns the answer.
fn is_include(key: &str) -> bool {
    let lowered = lowercase_text(key);
    lowered == "include.path" || (lowered.starts_with("includeif.") && lowered.ends_with(".path"))
}

/// Tell whether a value names a path only git can resolve. Takes the value. Returns the answer.
pub fn expanded_by_git(value: &str) -> bool {
    EXPANDED_BY_GIT.iter().any(|prefix| value.starts_with(prefix))
}

/// Reads one working tree's settings: the git handle, the pass it runs within, the home folder `~`
/// names, the copy read in the place of a folder's files and the files already read.
pub struct Reader<'g> {
    pub git: &'g Git,
    pub pass: Option<&'g Pass>,
    pub home: Option<PathBuf>,
    stands_in: Option<StandsIn>,
    files_read: HashMap<PathBuf, Listed>,
}

impl<'g> Reader<'g> {
    /// Start a reader. Takes the git handle and the pass or none. Returns it, with the home folder
    /// the inherited environment names, else the account's.
    pub fn new(git: &'g Git, pass: Option<&'g Pass>) -> Reader<'g> {
        let home = Some(Environment::from_os_variables(git.inherited.clone()).home());
        Reader { git, pass, home, stands_in: None, files_read: HashMap::new() }
    }

    /// Read a copy of a folder's files at that folder's place, with any of its branches checked out.
    pub fn with_a_copy_in_place(self, stands_in: StandsIn) -> Reader<'g> {
        Reader { stands_in: Some(stands_in), ..self }
    }

    /// Tell whether the files read are a copy's.
    pub(super) fn reads_a_copy(&self) -> bool {
        self.stands_in.is_some()
    }

    /// Give the place to read what lies at a path.
    pub(super) fn on_disk<'p>(&self, path: &'p Path) -> Cow<'p, Path> {
        self.stands_in.as_ref().map_or(Cow::Borrowed(path), |stands_in| Cow::Owned(stands_in.on_disk(path)))
    }

    /// Follow every link and `..` of a path.
    pub(super) fn real_path(&self, path: &Path) -> PathBuf {
        self.stands_in.as_ref().map_or_else(|| real_path(path), |stands_in| stands_in.real_path(path))
    }

    /// Name the file or folder a path reaches.
    pub(super) fn identity(&self, path: &Path) -> Identity {
        file_identity(&self.on_disk(path))
    }

    /// Find the file the system opens for a path from configuration, if it differs from the one `resolve` names.
    fn opened_instead(&self, base: &Path, value: &str) -> Option<PathBuf> {
        let Some(stands_in) = &self.stands_in else { return places::opened_instead(base, Path::new(value), self.home.as_deref()) };
        let named = places::joined_to(base, Path::new(value), self.home.as_deref());
        let opened = stands_in.real_path(&named);
        (stands_in.on_disk(&named).exists() && opened != stands_in.real_path(&normalised(&named))).then(|| tidy(opened))
    }

    /// Resolve a path git reads from configuration. Takes the folder it is relative to and the value.
    /// Returns the path.
    pub fn resolve(&self, base: &Path, value: impl AsRef<Path>) -> PathBuf {
        places::resolve(base, value.as_ref(), self.home.as_deref())
    }

    /// List one configuration file once in this reading. Takes the file. Returns its pairs, or the
    /// reason git listed none.
    fn listed(&mut self, path: &Path) -> Listed {
        let written = normalised(path);
        if !self.files_read.contains_key(&written) {
            let listed = list_config_file(self.git, &self.on_disk(path));
            self.files_read.insert(written.clone(), listed);
        }
        self.files_read[&written].clone()
    }

    /// Read a configuration file and every file it includes, each conditional include taken.
    /// Takes the file, the reading, how many includes deep it is, the real paths already on the
    /// include chain, where to note the includes only git can resolve (none to note nothing), and
    /// where to collect the entries of each file the system opens for an include in place of the
    /// written one (none to read only the written one). Returns the entries in git's order, without
    /// those collected for opened files.
    pub fn read_config(
        &mut self,
        path: &Path,
        surface: &mut Reading,
        depth: usize,
        seen: &[PathBuf],
        mut unsure: Option<&mut Vec<String>>,
        mut opened: Option<&mut Vec<ConfigEntry>>,
    ) -> Vec<ConfigEntry> {
        let pairs = match self.listed(path) {
            Ok(pairs) => pairs,
            Err(why) => {
                surface.unexamined.push(format!("{}: {why}", shown(path)));
                return Vec::new();
            }
        };
        let mut chain = seen.to_vec();
        chain.push(self.real_path(path));
        let mut entries = Vec::new();
        for (key, value) in pairs {
            entries.push(ConfigEntry { key: key.clone(), value: value.clone(), source: path.to_path_buf() });
            let Some(value) = value.filter(|value| !value.is_empty() && is_include(&key)) else { continue };
            let folder = parent(path);
            let target = self.resolve(&folder, &value);
            let conditional = lowercase_text(&key) != "include.path";
            surface.includes.push(Included { source: path.to_path_buf(), target: target.clone(), conditional });
            if let Some(unsure) = unsure.as_deref_mut().filter(|_| expanded_by_git(&value)) {
                unsure.push(format!("{}: {key} names a path only git can resolve", shown(path)));
            }
            if depth + 1 >= MAX_INCLUDE_DEPTH {
                surface.unexamined.push(format!("{}: includes nest deeper than {MAX_INCLUDE_DEPTH}", shown(&target)));
                continue;
            }
            let as_opened = opened.is_some().then(|| self.opened_instead(&folder, &value)).flatten();
            for (each, is_opened) in [(Some(target), false), (as_opened, true)] {
                let Some(each) = each.filter(|each| !chain.contains(&self.real_path(each))) else { continue };
                let read = self.read_config(&each, surface, depth + 1, &chain, unsure.as_deref_mut(), opened.as_deref_mut());
                match opened.as_deref_mut() {
                    Some(collected) if is_opened => collected.extend(read),
                    _ => entries.extend(read),
                }
            }
        }
        entries
    }
}
