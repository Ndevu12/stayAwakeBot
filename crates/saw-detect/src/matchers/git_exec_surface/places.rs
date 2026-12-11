//! Where the programs and files a command names sit, and whether others can plant code there, with
//! paths compared the way Python's `Path` compares them.

use saw_platform::files::Disk;
use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::shell_words::{Splitting, split};

use super::surface::ExecSurface;
use crate::matchers::symlink::normalised;

const SCRATCH_ROOTS: [&str; 4] = ["/tmp", "/var/tmp", "/private/tmp", "/dev/shm"];
const MOST_PROGRAM_TOKENS: usize = 2;
const MOST_POINTED_FILES: usize = 8;
pub const INSIDE_A_GIT_DIRECTORY: &str = "inside the git directory, outside its hooks";

/// Split a path as Python's `PurePosixPath` does. Takes the path. Returns its anchor and its parts.
fn anchored(path: &str) -> (&'static str, Vec<&str>) {
    let anchor = if path.starts_with("//") && !path.starts_with("///") {
        "//"
    } else if path.starts_with('/') {
        "/"
    } else {
        ""
    };
    (anchor, path.split('/').filter(|part| !part.is_empty() && *part != ".").collect())
}

/// Write a path as `str(Path(path))` does. Takes the path. Returns it.
pub fn shown(path: &str) -> String {
    let (anchor, parts) = anchored(path);
    let text = format!("{anchor}{}", parts.join("/"));
    if text.is_empty() { ".".to_string() } else { text }
}

/// Tell whether a path is a folder or sits inside it. Takes the path and the folder. Returns the
/// answer.
pub fn within(path: &str, folder: &str) -> bool {
    let ((anchor, parts), (folder_anchor, folder_parts)) = (anchored(path), anchored(folder));
    anchor == folder_anchor && parts.starts_with(&folder_parts)
}

/// Write a path relative to a folder as `Path.relative_to` does. Takes the path and the folder.
/// Returns it, or None when the path is not inside the folder.
pub fn relative_to(path: &str, folder: &str) -> Option<String> {
    let ((anchor, parts), (folder_anchor, folder_parts)) = (anchored(path), anchored(folder));
    if anchor != folder_anchor || !parts.starts_with(&folder_parts) {
        return None;
    }
    let rest = parts[folder_parts.len()..].join("/");
    Some(if rest.is_empty() { ".".to_string() } else { rest })
}

/// Join a path to a folder as `Path(folder) / path` does. Takes the folder and the path. Returns
/// the joined path.
pub fn joined(folder: &str, path: &str) -> String {
    if path.starts_with('/') { shown(path) } else { shown(&format!("{folder}/{path}")) }
}

/// Return the folder a path sits in as `Path.parent` does. Takes the path. Returns the folder.
fn parent(path: &str) -> String {
    let (anchor, mut parts) = anchored(path);
    parts.pop();
    shown(&format!("{anchor}{}", parts.join("/")))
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
fn under_scratch(path: &str, disk: &dyn Disk) -> bool {
    let written = normalised(&disk.expand_user(path));
    SCRATCH_ROOTS.iter().any(|root| within(&written, root))
}

/// List the git folders that are the repository's own: its own, and those inside it or its
/// working tree. Takes the surface and the disk. Returns them.
pub fn own_git_dirs<'s>(surface: &'s ExecSurface, disk: &dyn Disk) -> Vec<&'s String> {
    let own: Vec<String> =
        [Some(&surface.work_tree), surface.git_dir.as_ref(), surface.common_dir.as_ref()].into_iter().flatten().map(|path| disk.real_path(path)).collect();
    surface.git_dirs.iter().filter(|git_dir| own.iter().any(|folder| within(&disk.real_path(git_dir), folder))).collect()
}

/// Tell whether a path sits inside one of the git folders, outside its hooks. Takes the path, the
/// git folders and the disk. Returns the answer.
pub fn in_git_dir_outside_hooks(path: &str, git_dirs: &[&String], disk: &dyn Disk) -> bool {
    let real = disk.real_path(path);
    git_dirs.iter().any(|git_dir| {
        let root = disk.real_path(git_dir);
        within(&real, &root) && !within(&real, &joined(&root, "hooks"))
    })
}

/// Say why a program or folder sits where others can plant code. Takes the path, the surface and
/// the disk. Returns the reason, or None.
pub fn unsafe_location(path: &str, surface: &ExecSurface, disk: &dyn Disk) -> Option<&'static str> {
    let own: Vec<String> = std::iter::once(&surface.work_tree).chain(own_git_dirs(surface, disk)).map(|folder| disk.real_path(folder)).collect();
    let real = disk.real_path(path);
    let inside = own.iter().any(|folder| within(&real, folder));
    if under_scratch(path, disk) && !inside {
        return Some("under a shared scratch directory");
    }
    if disk.others_may_write(path) || disk.others_may_write(&parent(path)) {
        return Some("in a world-writable directory");
    }
    let every: Vec<&String> = surface.git_dirs.iter().collect();
    in_git_dir_outside_hooks(path, &every, disk).then_some(INSIDE_A_GIT_DIRECTORY)
}

/// Name the program and the script a command line runs, where they are written as paths. Takes the
/// command line, the folder git runs it from and the disk. Returns their paths.
pub fn program_paths(text: &str, work_tree: &str, disk: &dyn Disk) -> Vec<String> {
    let mut found: Vec<Option<String>> = Vec::new();
    for word in words(text) {
        if word.starts_with('-') || word.split('/').next().unwrap_or_default().contains('=') {
            continue;
        }
        if word.contains('/') || word.starts_with('~') {
            let expanded = disk.expand_user(&word);
            let placed = if expanded.starts_with('/') { expanded } else { joined(work_tree, &expanded) };
            found.push(Some(normalised(&placed)));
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
pub fn pointed_files(text: &str, surface: &ExecSurface, base: &str, disk: &dyn Disk) -> Vec<String> {
    let home = disk.home();
    let roots: Vec<String> = [base, surface.work_tree.as_str()]
        .into_iter()
        .chain(surface.git_dirs.iter().map(String::as_str))
        .chain(std::iter::once(home.as_str()))
        .map(|root| disk.real_path(root))
        .collect();
    let mut found: Vec<String> = Vec::new();
    for word in words(text) {
        for part in word.split('=') {
            if part.is_empty() || part.starts_with('-') {
                continue;
            }
            if !part.contains('/') && !part.contains('.') && !disk.is_regular_file(&joined(base, part)) {
                continue;
            }
            let expanded = disk.expand_user(part);
            let real = disk.real_path(&if expanded.starts_with('/') { shown(&expanded) } else { joined(base, &expanded) });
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
