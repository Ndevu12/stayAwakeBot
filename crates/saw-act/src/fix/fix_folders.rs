//! The folders a fix keeps its base's files in, each file under exactly the name it is stored by.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use saw_git::Git;
use saw_platform::files::path_of_text;
use saw_platform::sandbox::paths::real_path;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::led_links::LedLinks;

/// One folder of a fix's files, and the folder the originals of what is changed in it are kept in.
#[derive(Debug, Clone)]
pub struct FixFolder {
    pub dir: PathBuf,
    pub rollback: PathBuf,
    /// The folder of the run made for `dir` alone.
    made_for_it: PathBuf,
    led: LedLinks,
}

/// The folders of a fix's files: the first holds every file it can, each later one the files whose place another file has in those before it.
#[derive(Debug, Clone)]
pub struct FixFolders {
    first: FixFolder,
    later: Vec<FixFolder>,
    held_apart: BTreeMap<SurrogateText, usize>,
}

impl FixFolder {
    /// Give the target git stores for a link in the folder that holds this one.
    pub(super) fn stored_target(&self, link: &Path, held: PathBuf) -> PathBuf {
        match link.strip_prefix(&self.dir) {
            Ok(named) => self.led.stored_target(named, held),
            Err(_) => held,
        }
    }
}

impl FixFolders {
    /// Lead each stored link the first folder holds where it leads in the repository's main checkout, None when one could not be written.
    pub(super) fn with_links_led<'n>(mut self, git: &Git, repo: &Path, links: impl Iterator<Item = &'n SurrogateText>) -> Option<FixFolders> {
        let held: Vec<&SurrogateText> = links.filter(|link| !self.held_apart.contains_key(*link)).collect();
        self.first.led = LedLinks::lead(git, repo, &self.first.dir, held.into_iter()).ok()?;
        Some(self)
    }

    /// The first folder, the only one unless the disk takes two stored names for one.
    pub fn first(&self) -> &FixFolder {
        &self.first
    }

    /// Every folder, the first one first.
    pub fn all(&self) -> impl Iterator<Item = &FixFolder> {
        std::iter::once(&self.first).chain(&self.later)
    }

    /// The folder that holds a stored file.
    pub fn holding(&self, path: &SurrogateText) -> &FixFolder {
        self.held_apart.get(path).map_or(&self.first, |at| &self.later[*at])
    }

    /// Name each file the first folder cannot hold.
    pub fn held_apart(&self) -> impl Iterator<Item = &SurrogateText> {
        self.held_apart.keys()
    }

    /// Give each folder with the items whose file it holds: the first always, a later one only with items.
    pub fn with_their<T: Clone>(&self, items: &[T], path_of: impl Fn(&T) -> &SurrogateText) -> Vec<(&FixFolder, Vec<T>)> {
        let held_in = |at: Option<usize>| -> Vec<T> { items.iter().filter(|item| self.held_apart.get(path_of(item)).copied() == at).cloned().collect() };
        let later = self.later.iter().enumerate().map(|(at, folder)| (folder, held_in(Some(at)))).filter(|(_, items)| !items.is_empty());
        std::iter::once((&self.first, held_in(None))).chain(later).collect()
    }

    /// Delete every folder of files.
    pub fn remove(&self) {
        for folder in self.all() {
            let _ = fs::remove_dir_all(&folder.made_for_it);
        }
    }
}

/// Gives each stored file a place under its exact name, opening a further folder when another file has it.
pub(super) struct Placing<'a> {
    scratch: &'a Scratch,
    /// The name of the repository's own folder, which a relative link may lead back in by.
    named: Option<OsString>,
    folders: Vec<Filling>,
    held_apart: BTreeMap<SurrogateText, usize>,
}

/// A folder being filled, and the folders made in it under their exact names.
struct Filling {
    folder: FixFolder,
    made: BTreeSet<PathBuf>,
}

impl<'a> Placing<'a> {
    /// Start with no folder, each later one to carry the name of the repository's own.
    pub(super) fn new(scratch: &'a Scratch, repo: &Path) -> Placing<'a> {
        Placing { scratch, named: real_path(repo).file_name().map(OsString::from), folders: Vec::new(), held_apart: BTreeMap::new() }
    }

    /// Make the folders above these files in the first folder, each where nothing under another name has its place.
    pub(super) fn make_folders_of<'p>(&mut self, mut paths: impl Iterator<Item = &'p SurrogateText>) -> Option<()> {
        if self.folders.is_empty() {
            self.folders.push(self.another()?);
        }
        paths.try_for_each(|path| self.folders[0].free_place(&path_of_text(path)?).ok().map(|_| ()))
    }

    /// Write a stored file in the first folder where its place is free, giving that place, or None when it could not be written.
    pub(super) fn place(&mut self, path: &SurrogateText, write: &dyn Fn(&Path) -> io::Result<()>) -> Option<PathBuf> {
        let relative = path_of_text(path)?;
        for at in 0..=self.folders.len() {
            if at == self.folders.len() {
                self.folders.push(self.another()?);
            }
            if let Some(place) = self.folders[at].free_place(&relative).ok()? {
                write(&place).ok()?;
                if at > 0 {
                    self.held_apart.insert(path.clone(), at - 1);
                }
                return Some(place);
            }
        }
        None
    }

    /// Name each file written that the first folder could not hold.
    pub(super) fn held_apart(&self) -> impl Iterator<Item = &SurrogateText> {
        self.held_apart.keys()
    }

    /// Give the folders filled, one empty folder when nothing was placed.
    pub(super) fn done(mut self) -> Option<FixFolders> {
        if self.folders.is_empty() {
            self.folders.push(self.another()?);
        }
        let mut folders = self.folders.into_iter().map(|filling| filling.folder);
        let first = folders.next()?;
        Some(FixFolders { first, later: folders.collect(), held_apart: self.held_apart })
    }

    /// Give the folders back unused.
    pub(super) fn release(self) {
        for filling in self.folders {
            self.scratch.release_path(&filling.folder.made_for_it);
            self.scratch.release_path(&filling.folder.rollback);
        }
    }

    /// Make a further folder under the repository's name, or without it where the disk refuses the name.
    fn another(&self) -> Option<Filling> {
        let made_for_it = self.scratch.new_dir("the fix worktree", None).ok()?;
        let named = self.named.as_ref().map(|name| made_for_it.join(name)).filter(|dir| fs::create_dir(dir).is_ok());
        let rollback = self.scratch.new_dir("rollback", None).ok()?;
        Some(Filling { folder: FixFolder { dir: named.unwrap_or_else(|| made_for_it.clone()), rollback, made_for_it, led: LedLinks::default() }, made: BTreeSet::new() })
    }
}

impl Filling {
    /// Make the folders above a path and give its place, None when something under another name has the place of one of them or of the file.
    fn free_place(&mut self, relative: &Path) -> io::Result<Option<PathBuf>> {
        let mut above: Vec<&Path> = relative.ancestors().skip(1).filter(|folder| !folder.as_os_str().is_empty()).take_while(|folder| !self.made.contains(*folder)).collect();
        above.reverse();
        for folder in above {
            match fs::create_dir(self.folder.dir.join(folder)) {
                Ok(()) => self.made.insert(folder.to_path_buf()),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(None),
                Err(error) => return Err(error),
            };
        }
        let place = self.folder.dir.join(relative);
        Ok(fs::symlink_metadata(&place).is_err().then_some(place))
    }
}
