//! Tests for folders named in bytes other than text, joined where git on Windows writes one name on a disk that ignores letter case.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use saw_git::history::GitRepo;
use saw_git::history::links_followed::LedTo;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

mod support;

/// A repository in the sandbox with the git that reads it.
struct Repository {
    _isolated: Isolated,
    git: Git,
    path: PathBuf,
}

impl Repository {
    fn new(name: &str) -> Repository {
        let isolated = Isolated::new(name).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
        let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
        let path = isolated.folder("repo").unwrap();
        let repository = Repository { _isolated: isolated, git, path };
        repository.make(&["init", "-q", "-b", "main"]);
        repository
    }

    fn make(&self, args: &[&str]) -> String {
        support::fixture_git(&self.git.inherited, &self.path, args, &[]).trim().to_string()
    }
}

#[test]
fn a_folder_named_in_bytes_other_than_text_is_one_folder_where_git_on_windows_writes_one_name() {
    let repository = Repository::new("links-other-bytes");
    let reaches_a_file = |target: &[u8], beside: &[(&[u8], &[u8])]| {
        let mut files: Vec<(Vec<u8>, &str, Vec<u8>)> = vec![(b".vscode/tasks.json".to_vec(), "120000", target.to_vec())];
        files.extend(beside.iter().map(|(path, content)| (path.to_vec(), "100644", content.to_vec())));
        let root: String = stored_tree(&repository, &files).iter().map(|byte| format!("{byte:02x}")).collect();
        let commit = repository.make(&["commit-tree", "-m", "other bytes", &root]);
        let objects = GitRepo::new(&repository.path, &repository.git, None);
        let asked = [(commit, SurrogateText::from(".vscode/tasks.json"))];
        let in_each_view = objects.with_and_without_missing_folders(|objects| objects.led_to_where_held(&asked)).unwrap();
        in_each_view.iter().any(|led_to| matches!(&led_to[..], [Ok(LedTo::File(..))]))
    };
    assert!(!reaches_a_file(b"../x\xff/t.json", &[(b"x\xff/readme", b"1"), (b"x\xfe/t.json", b"{}")]));
    assert!(reaches_a_file(b"../x\xfe/t.json", &[(b"x\xff/readme", b"1"), (b"x\xfe/t.json", b"{}")]));
    assert!(reaches_a_file(b"../x\xc4/t.json", &[(b"x\xc4/readme", b"1"), (b"x\xe4/t.json", b"{}")]));
    assert!(reaches_a_file(b"../Tools/x\xc4/t.json", &[(b"Tools/x\xc4/readme", b"1"), (b"tools/x\xc4/t.json", b"{}")]));
    assert!(reaches_a_file(b"../x\x80/t.json", &[(b"x\x80/readme", b"1"), (b"X80/t.json", b"{}")]));
}

#[test]
fn the_folders_at_a_place_named_in_bytes_other_than_text_are_those_git_on_windows_writes_there() {
    let repository = Repository::new("listing-other-bytes");
    let files: Vec<(Vec<u8>, &str, Vec<u8>)> = [b"Tools/x\xc4/readme".as_slice(), b"tools/x\xc4/a", b"x\xff/b", b"x\xfe/c", b"X80/d"].iter().map(|path| (path.to_vec(), "100644", b"1".to_vec())).collect();
    let root: String = stored_tree(&repository, &files).iter().map(|byte| format!("{byte:02x}")).collect();
    let commit = repository.make(&["commit-tree", "-m", "other bytes", &root]);
    let objects = GitRepo::new(&repository.path, &repository.git, None);
    let asked: Vec<(String, SurrogateText)> = [b"Tools/x\xc4".as_slice(), b"x\xff", b"x\x80"].iter().map(|place| (commit.clone(), decoded(place))).collect();
    let found: Vec<Vec<SurrogateText>> = objects.folders_in_any_case_at(&asked).unwrap().into_iter().map(|folders| folders.into_iter().map(|(path, _)| path).collect()).collect();
    assert_eq!(found, [vec![decoded(b"Tools/x\xc4"), decoded(b"tools/x\xc4")], vec![decoded(b"x\xff")], vec![decoded(b"X80")]]);
}

/// Store a folder of some files, each by its path, mode and content, the folders on their paths with it. Gives its id.
fn stored_tree(repository: &Repository, files: &[(Vec<u8>, &str, Vec<u8>)]) -> Vec<u8> {
    let (mut entries, mut folders): (Vec<(Vec<u8>, Vec<u8>)>, BTreeMap<Vec<u8>, Vec<(Vec<u8>, &str, Vec<u8>)>>) = (Vec::new(), BTreeMap::new());
    for (path, mode, content) in files {
        match path.iter().position(|byte| *byte == b'/') {
            None => entries.push((path.clone(), [mode.as_bytes(), b" ", path, b"\0", &stored_object(repository, "blob", content)].concat())),
            Some(at) => folders.entry(path[..at].to_vec()).or_default().push((path[at + 1..].to_vec(), mode, content.clone())),
        }
    }
    for (name, inside) in folders {
        let id = stored_tree(repository, &inside);
        entries.push(([name.as_slice(), b"/"].concat(), [b"40000 ", name.as_slice(), b"\0", &id].concat()));
    }
    entries.sort();
    stored_object(repository, "tree", &entries.into_iter().flat_map(|(_, entry)| entry).collect::<Vec<u8>>())
}

/// Store an object of a kind with some content. Gives the bytes of its id.
fn stored_object(repository: &Repository, kind: &str, content: &[u8]) -> Vec<u8> {
    let written = repository.path.with_file_name("stored-object");
    fs::write(&written, content).unwrap();
    let id = repository.make(&["hash-object", "-w", "--literally", "-t", kind, written.to_str().unwrap()]);
    (0..id.len()).step_by(2).map(|at| u8::from_str_radix(&id[at..at + 2], 16).unwrap()).collect()
}
