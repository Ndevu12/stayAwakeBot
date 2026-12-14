//! Where the programs and files a command names sit, and whether others can plant code there, with
//! paths compared the way Python's `Path` compares them.

use std::path::{Path, PathBuf};

use saw_platform::files::python_paths::{joined as joined_text, normpath, path_of_points, starts_at_root};
use saw_platform::files::{Disk, path_text};
use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::posix_paths::PurePosixPath;
use saw_utils::shell_words::{Splitting, split};

use super::surface::ExecSurface;

const SCRATCH_ROOTS: [&str; 4] = ["/tmp", "/var/tmp", "/private/tmp", "/dev/shm"];
const MOST_PROGRAM_TOKENS: usize = 2;
const MOST_POINTED_FILES: usize = 8;
pub const INSIDE_A_GIT_DIRECTORY: &str = "inside the git directory, outside its hooks";

/// Read a path as Python's `PurePosixPath` reads the text it holds for it. Takes the path. Returns
/// its root and its parts, every byte kept.
fn pure(path: &Path) -> PurePosixPath {
    PurePosixPath::new(&path_text(path).code_points())
}

/// Write a path as `str(Path(path))` does. Takes the path. Returns the text, every byte kept.
pub fn shown_text(path: &Path) -> SurrogateText {
    SurrogateText::from_code_points(pure(path).text())
}

/// Write a path as `Path(path)` holds it. Takes the path. Returns it.
pub fn shown(path: &Path) -> PathBuf {
    path_of_points(pure(path).text())
}

/// Tell whether a path is a folder or sits inside it. Takes the path and the folder. Returns the
/// answer.
pub fn within(path: &Path, folder: &Path) -> bool {
    pure(path).relative_to(&pure(folder)).is_some()
}

/// Write a path relative to a folder as `Path.relative_to` does. Takes the path and the folder.
/// Returns it, or None when the path is not inside the folder.
pub fn relative_to(path: &Path, folder: &Path) -> Option<SurrogateText> {
    pure(path).relative_to(&pure(folder)).map(|rest| SurrogateText::from_code_points(rest.text()))
}

/// Join a path to a folder as `Path(folder) / path` does. Takes the folder and the path. Returns
/// the joined path.
pub fn joined(folder: &Path, path: &Path) -> PathBuf {
    shown(&joined_text(folder, path))
}

/// Return the folder a path sits in as `Path.parent` does. Takes the path. Returns the folder.
fn parent(path: &Path) -> PathBuf {
    let read = pure(path);
    path_of_points(read.first_parts(read.parts().len().saturating_sub(1)).text())
}

/// Split a command line into words as `shlex.split` does, or at white space when it does not
/// split. Takes the command line, Rust text read from a file. Returns the words.
pub fn words(text: &str) -> Vec<String> {
    match split(text, Splitting { operators: false, comments: false }) {
        Ok(words) => words.iter().map(SurrogateText::with_surrogates_replaced).collect(),
        Err(_) => text.split(is_space).filter(|word| !word.is_empty()).map(String::from).collect(),
    }
}

/// Tell whether a path leads under a shared scratch folder, read as written. Takes the path and the
/// disk. Returns the answer.
fn under_scratch(path: &Path, disk: &dyn Disk) -> bool {
    let written = normpath(&disk.expand_user(path));
    SCRATCH_ROOTS.iter().any(|root| within(&written, Path::new(root)))
}

/// List the git folders that are the repository's own: its own, and those inside it or its
/// working tree. Takes the surface and the disk. Returns them.
pub fn own_git_dirs<'s>(surface: &'s ExecSurface, disk: &dyn Disk) -> Vec<&'s PathBuf> {
    let own: Vec<PathBuf> =
        [Some(&surface.work_tree), surface.git_dir.as_ref(), surface.common_dir.as_ref()].into_iter().flatten().map(|path| disk.real_path(path)).collect();
    surface.git_dirs.iter().filter(|git_dir| own.iter().any(|folder| within(&disk.real_path(git_dir), folder))).collect()
}

/// Tell whether a path sits inside one of the git folders, outside its hooks. Takes the path, the
/// git folders and the disk. Returns the answer.
pub fn in_git_dir_outside_hooks(path: &Path, git_dirs: &[&PathBuf], disk: &dyn Disk) -> bool {
    let real = disk.real_path(path);
    git_dirs.iter().any(|git_dir| {
        let root = disk.real_path(git_dir);
        within(&real, &root) && !within(&real, &joined(&root, Path::new("hooks")))
    })
}

/// Say why a program or folder sits where others can plant code. Takes the path, the surface and
/// the disk. Returns the reason, or None.
pub fn unsafe_location(path: &Path, surface: &ExecSurface, disk: &dyn Disk) -> Option<&'static str> {
    let own: Vec<PathBuf> = std::iter::once(&surface.work_tree).chain(own_git_dirs(surface, disk)).map(|folder| disk.real_path(folder)).collect();
    let real = disk.real_path(path);
    let inside = own.iter().any(|folder| within(&real, folder));
    if under_scratch(path, disk) && !inside {
        return Some("under a shared scratch directory");
    }
    if disk.others_may_write(path) || disk.others_may_write(&parent(path)) {
        return Some("in a world-writable directory");
    }
    let every: Vec<&PathBuf> = surface.git_dirs.iter().collect();
    in_git_dir_outside_hooks(path, &every, disk).then_some(INSIDE_A_GIT_DIRECTORY)
}

/// Name the program and the script a command line runs, where they are written as paths. Takes the
/// command line, the folder git runs it from and the disk. Returns their paths.
pub fn program_paths(text: &str, work_tree: &Path, disk: &dyn Disk) -> Vec<PathBuf> {
    let mut found: Vec<Option<PathBuf>> = Vec::new();
    for word in words(text) {
        if word.starts_with('-') || word.split('/').next().unwrap_or_default().contains('=') {
            continue;
        }
        if word.contains('/') || word.starts_with('~') {
            let expanded = disk.expand_user(Path::new(&word));
            let placed = if starts_at_root(&expanded) { expanded } else { joined(work_tree, &expanded) };
            found.push(Some(normpath(&placed)));
        } else {
            found.push(None);
        }
        if found.len() >= MOST_PROGRAM_TOKENS {
            break;
        }
    }
    found.into_iter().flatten().collect()
}

/// Find the files a command line names inside the repository, its git folders or the home folder.
/// Takes the command line, the surface, the folder git runs it from and the disk. Returns their
/// resolved paths.
pub fn pointed_files(text: &str, surface: &ExecSurface, base: &Path, disk: &dyn Disk) -> Vec<PathBuf> {
    let home = disk.home();
    let roots: Vec<PathBuf> = [base, surface.work_tree.as_path()]
        .into_iter()
        .chain(surface.git_dirs.iter().map(PathBuf::as_path))
        .chain(std::iter::once(home.as_path()))
        .map(|root| disk.real_path(root))
        .collect();
    let mut found: Vec<PathBuf> = Vec::new();
    for word in words(text) {
        for part in word.split('=') {
            if part.is_empty() || part.starts_with('-') {
                continue;
            }
            if !part.contains('/') && !part.contains('.') && !disk.is_regular_file(&joined(base, Path::new(part))) {
                continue;
            }
            let expanded = disk.expand_user(Path::new(part));
            let real = disk.real_path(&if starts_at_root(&expanded) { shown(&expanded) } else { joined(base, &expanded) });
            if roots.iter().any(|root| within(&real, root)) && disk.is_regular_file(&real) && !found.contains(&real) {
                found.push(real);
            }
        }
        if found.len() >= MOST_POINTED_FILES {
            break;
        }
    }
    found
}
