//! Reads a repository's own configuration files as data, following their includes, and asks git what
//! it reads for each view.

use super::*;

impl<'a> Surface<'a> {
    pub(super) fn resolve(&self, base: &Path, value: &OsStr) -> PathBuf {
        paths::resolve(base, value, self.environ)
    }

    /// Read one configuration file as data, without its includes: its pairs in file order and None,
    /// or no pairs and the reason it was not read. An absent file reads empty.
    pub(super) fn list_config_file(&self, path: &Path) -> ConfigFile {
        if !paths::lexists(path) {
            return (Vec::new(), None);
        }
        if !paths::is_regular_file(path) {
            return (Vec::new(), Some("not a regular file".into()));
        }
        match fs::metadata(path) {
            Ok(found) if found.len() > MAX_CONFIG_BYTES => return (Vec::new(), Some("too large to read".into())),
            Err(error) => return (Vec::new(), Some(paths::error_name(&error).into())),
            _ => {}
        }
        let answer = self.git.answer(&Call::settings_file(path));
        match answer.code {
            None => (Vec::new(), Some("git could not be run".into())),
            Some(0) => (split_entries(&answer.stdout), None),
            Some(_) => (Vec::new(), Some("git could not read it".into())),
        }
    }

    /// Start reading the files a repository's settings live in, all at once.
    pub(super) fn read_ahead(&self, files: &[PathBuf]) {
        self.git.run_all(&file_reads(files));
    }

    /// Read a configuration file and every file it includes, each conditional include taken, in the
    /// order git applies them, with those `opened` collects left out.
    pub(super) fn read_config(&mut self, path: &Path, depth: usize, seen: &HashSet<PathBuf>, mut unsure: Option<&mut Vec<String>>,
                   cached: bool, mut opened: Option<&mut Vec<Entry>>) -> Vec<Entry> {
        let (pairs, why) = if cached {
            let written = absolute(path);
            if !self.files_read.contains_key(&written) {
                let listed = self.list_config_file(path);
                self.files_read.insert(written.clone(), listed);
            }
            self.files_read[&written].clone()
        } else {
            self.list_config_file(path)
        };
        if let Some(why) = why {
            self.unexamined.push(format!("{}: {why}", path.display()));
            return Vec::new();
        }
        let real = paths::real_path(path);
        let parent = path.parent().unwrap_or(Path::new("")).to_path_buf();
        let mut entries = Vec::new();
        for (key, value) in pairs {
            entries.push(Entry { key: key.clone(), value: value.clone(), source: path.to_path_buf() });
            let Some(value) = value.filter(|value| !value.is_empty() && is_include(&key)) else { continue };
            let target = self.resolve(&parent, &value);
            if reaches_a_per_process_path(&target) {
                self.unexamined.push(format!("{}: {key} names a file each process finds in a place of its own", path.display()));
                continue;
            }
            if expanded_by_git(&value) {
                if let Some(unsure) = unsure.as_deref_mut() {
                    unsure.push(format!("{}: {key} names a path only git can resolve", path.display()));
                }
            }
            if depth + 1 >= MAX_INCLUDE_DEPTH {
                self.unexamined.push(format!("{}: includes nest deeper than {MAX_INCLUDE_DEPTH}", target.display()));
                continue;
            }
            let mut deeper = seen.clone();
            deeper.insert(real.clone());
            for (each, as_opened) in [(Some(target), false), (self.opened_instead(&parent, &value), true)] {
                let Some(each) = each else { continue };
                if (as_opened && opened.is_none()) || deeper.contains(&paths::real_path(&each)) {
                    continue;
                }
                let read = self.read_config(&each, depth + 1, &deeper, unsure.as_deref_mut(), cached, opened.as_deref_mut());
                match (as_opened, opened.as_deref_mut()) {
                    (true, Some(opened)) => opened.extend(read),
                    _ => entries.extend(read),
                }
            }
        }
        entries
    }

    /// Find the file the system opens for an include, None for the one `resolve` names.
    pub(super) fn opened_instead(&self, base: &Path, value: &OsStr) -> Option<PathBuf> {
        let expanded = paths::expanded(value, self.environ);
        let joined = if expanded.is_absolute() { expanded } else { base.join(expanded) };
        let opened = fs::canonicalize(&joined).ok()?;
        (opened != paths::real_path(&paths::normalize(&joined))).then_some(opened)
    }

    /// Read the configuration of one repository in the order git applies it.
    pub(super) fn repo_config(&mut self, git_dir: &Path, common_dir: &Path, unsure: &mut Vec<String>, opened: &mut Vec<Entry>) -> Vec<Entry> {
        let mut files = vec![common_dir.join("config"), common_dir.join("config.worktree")];
        if git_dir.join("config.worktree") != files[1] {
            files.push(git_dir.join("config.worktree"));
        }
        self.read_ahead(&files);
        let none = HashSet::new();
        let mut entries = Vec::new();
        for file in files {
            entries.extend(self.read_config(&file, 0, &none, Some(&mut *unsure), true, Some(&mut *opened)));
        }
        entries
    }

    /// Ask git which settings files it reads for one repository view.
    pub(super) fn repository_settings(&self, place: &Path) -> Option<Reported> {
        let state = Call::repository(place, &["rev-parse", "--is-bare-repository", "--show-toplevel"]);
        let bare = Call::repository(place, &["rev-parse", "--is-bare-repository"]);
        let listing = Call::settings(Some(place), &["config", "--list", "--show-origin", "--show-scope", "-z"]);
        self.git.run_all(&[bare.clone(), listing.clone()]);
        match self.git.answer(&bare).code {
            None => return None,
            Some(0) => {}
            Some(_) => return Some(Reported { files: Vec::new(), keys: Vec::new(), hooks_paths: Vec::new(), toplevel: None, git_runs_here: false }),
        }
        let listed = self.git.answer(&listing);
        let listed = listed.succeeded()?;
        let fields: Vec<&[u8]> = listed.split(|byte| *byte == 0).collect();
        let mut files: Vec<PathBuf> = Vec::new();
        let mut keys: Vec<String> = Vec::new();
        let mut sets_hooks_path = false;
        for triple in fields.chunks_exact(3) {
            let (scope, origin, entry) = (triple[0], triple[1], triple[2]);
            if !REPOSITORY_SCOPES.contains(&scope) || !origin.starts_with(b"file:") {
                continue;
            }
            let path = PathBuf::from(paths::as_written(&origin[5..]));
            let path = if path.is_absolute() { path } else { place.join(path) };
            if !files.contains(&path) {
                files.push(path);
            }
            let key = String::from_utf8_lossy(entry.split(|byte| *byte == b'\n').next().unwrap_or_default()).into_owned();
            sets_hooks_path = sets_hooks_path || key.to_lowercase() == "core.hookspath";
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        let mut hooks_paths = Vec::new();
        let mut toplevel = None;
        if sets_hooks_path {
            toplevel = self.git.answer(&state).succeeded().and_then(|out| {
                out.split(|byte| *byte == b'\n').nth(1).filter(|line| !line.is_empty())
                    .map(|line| PathBuf::from(paths::as_written(line)))
            });
            let expanded = self.git.answer(&Call::settings(Some(place), &["config", "--type=path", "--show-scope", "-z", "--get-all", "core.hookspath"]));
            let expanded = match expanded.succeeded() {
                Some(out) => out.to_vec(),
                None => {
                    let unset = self.git.answer(&Call::settings(Some(place), &["config", "--type=path", "--get-all", "core.hookspath"]));
                    if unset.code != Some(1) {
                        return None;
                    }
                    Vec::new()
                }
            };
            let parts: Vec<&[u8]> = expanded.split(|byte| *byte == 0).collect();
            for pair in parts.chunks_exact(2) {
                if REPOSITORY_SCOPES.contains(&pair[0]) {
                    hooks_paths.push(paths::as_written(pair[1]));
                }
            }
        }
        Some(Reported { files, keys, hooks_paths, toplevel, git_runs_here: true })
    }
}
