//! Reads the paths a command or file text names: its words with the working tree's top, the git
//! directory, the file's own folder and the home folder written out, and where each word may point.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use saw_platform::sandbox::paths::real_path;

use crate::Git;
use crate::working_tree::operator_files::home_expanded;

const TOP_SPELLINGS: [&str; 6] = ["$(git rev-parse --show-toplevel)", "`git rev-parse --show-toplevel`", "${PWD}", "$PWD", "$(pwd)", "`pwd`"];
const GIT_DIR_SPELLINGS: [&str; 5] = ["$(git rev-parse --absolute-git-dir)", "$(git rev-parse --git-dir)", "`git rev-parse --git-dir`", "${GIT_DIR}", "$GIT_DIR"];
const OWN_FOLDER_SPELLINGS: [&str; 6] = ["$(dirname -- \"$0\")", "$(dirname \"$0\")", "$(dirname -- $0)", "$(dirname $0)", "`dirname \"$0\"`", "`dirname $0`"];
const HOME_SPELLINGS: [&str; 2] = ["${HOME}", "$HOME"];
const SEPARATORS: &str = "\"'`,;:=()[]{}|&<>\t\r\n";
/// The most bytes of a file read for its words.
pub const LARGEST_CONFIG: usize = 1 << 20;

/// Where the paths a text names resolve from: the top of the working tree, the git directory and
/// the folder of the file the text came from.
pub struct Places<'a> {
    pub git: &'a Git,
    pub top: PathBuf,
    pub git_dir: PathBuf,
    pub beside: PathBuf,
}

impl Places<'_> {
    /// Make the places of a text that came from another folder.
    pub fn beside(&self, beside: &Path) -> Places<'_> {
        Places { git: self.git, top: self.top.clone(), git_dir: self.git_dir.clone(), beside: beside.to_path_buf() }
    }
}

/// Expand a leading `~` the way the operator's shell does.
pub fn expanded(git: &Git, word: &str) -> PathBuf {
    home_expanded(git, word).unwrap_or_else(|| PathBuf::from(word))
}

/// Split a text into words with each spelling of a place written out.
pub fn words(text: &str, places: &Places<'_>) -> Vec<String> {
    let home = expanded(places.git, "~");
    let mut text = text.to_string();
    let spelled: [(&[&str], &Path); 4] =
        [(&TOP_SPELLINGS, &places.top), (&GIT_DIR_SPELLINGS, &places.git_dir), (&OWN_FOLDER_SPELLINGS, &places.beside), (&HOME_SPELLINGS, &home)];
    for (spellings, place) in spelled {
        for spelling in spellings {
            text = text.replace(spelling, &place.to_string_lossy());
        }
    }
    text.chars().map(|letter| if SEPARATORS.contains(letter) { ' ' } else { letter }).collect::<String>().split_whitespace().map(String::from).collect()
}

/// Name each path the words may point to, from the top and from the file's own folder.
pub fn candidates(words: &[String], places: &Places<'_>) -> BTreeSet<PathBuf> {
    let mut found = BTreeSet::new();
    for word in words {
        if word.starts_with('-') || word.contains('$') {
            continue;
        }
        let path = expanded(places.git, word);
        if path.is_absolute() {
            found.insert(path);
        } else {
            found.insert(places.beside.join(&path));
            found.insert(places.top.join(&path));
        }
    }
    found
}

/// Name each path the words may point to inside the working tree, outside its git directory.
pub fn resolved(words: &[String], places: &Places<'_>) -> BTreeSet<String> {
    candidates(words, places).iter().filter_map(|candidate| in_the_tree(&places.top, candidate)).collect()
}

/// Name a path from the top of a working tree when it lies there, outside the git directory.
pub fn in_the_tree(top: &Path, path: &Path) -> Option<String> {
    let rel = relative(top, path)?;
    (rel != "." && rel != ".git" && !rel.starts_with(".git/")).then_some(rel)
}

/// Name a path from the top of the working tree, both resolved, None for a path outside it.
pub fn relative(top: &Path, path: &Path) -> Option<String> {
    let (resolved, root) = (real_path(path), real_path(top));
    let rest = resolved.strip_prefix(&root).ok()?;
    let parts: Vec<String> = rest.components().filter_map(|part| match part {
        Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
        _ => None,
    }).collect();
    Some(if parts.is_empty() { ".".to_string() } else { parts.join("/") })
}

/// Read a file's bytes as text for its words.
pub fn text_of(data: &[u8]) -> String {
    String::from_utf8_lossy(&data[..data.len().min(LARGEST_CONFIG)]).into_owned()
}

/// Write a path with its `.` and `..` parts applied as written.
pub fn normalised(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir if matches!(out.components().next_back(), Some(Component::Normal(_))) => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    if out.as_os_str().is_empty() { PathBuf::from(".") } else { out }
}
