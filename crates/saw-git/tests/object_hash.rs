//! Tests that saw hashes every object to the id git gives it, in both object formats.

use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use saw_git::calls::CAT_FILE_EVERY_OBJECT;
use saw_git::history::object_hash::{ObjectHasher, names_blob};
use saw_utils::encodings::hex::lower_hex;
use saw_git::{Folders, Git, Request};
use saw_platform::sandbox::Isolated;

mod support;

/// Hash every object a repository stores and check each one against its id, giving how many were checked.
fn every_object_hashes_to_its_id(isolated: &Isolated, repo: &Path) -> usize {
    let env = isolated.sandbox().env().os_variables().clone();
    let format = support::fixture_git(&env, repo, &["rev-parse", "--show-object-format"], &[]);
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    let git = Git::new(folders, env);
    let mut stream = BufReader::new(git.stream(None, &Request::new(Some(repo), CAT_FILE_EVERY_OBJECT.call())).unwrap());
    let mut checked = 0;
    let mut line = Vec::new();
    loop {
        line.clear();
        if stream.read_until(b'\n', &mut line).unwrap() == 0 {
            break;
        }
        let header = String::from_utf8(line.clone()).unwrap();
        let mut words = header.trim_end().split(' ');
        let (oid, kind, size) = (words.next().unwrap(), words.next().unwrap(), words.next().unwrap().parse::<usize>().unwrap());
        let mut content = vec![0; size + 1];
        stream.read_exact(&mut content).unwrap();
        let mut hash = ObjectHasher::for_format(&format).unwrap();
        hash.update(format!("{kind} {size}\0").as_bytes());
        hash.update(&content[..size]);
        assert_eq!(lower_hex(&hash.finish()), oid, "{format} {kind}");
        checked += 1;
    }
    assert!(stream.into_inner().finished());
    checked
}

#[test]
fn every_object_of_this_repository_hashes_to_its_id() {
    let isolated = Isolated::new("object-hash-here").unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").canonicalize().unwrap();
    assert!(every_object_hashes_to_its_id(&isolated, &root) > 0);
}

#[test]
fn every_object_of_a_sha256_repository_hashes_to_its_id() {
    let isolated = Isolated::new("object-hash-sha256").unwrap();
    let env = isolated.sandbox().env().os_variables().clone();
    let repo = isolated.folder("sha256").unwrap();
    let make = |args: &[&str]| support::fixture_git(&env, &repo, args, &[]);
    make(&["init", "-q", "-b", "main", "--object-format=sha256"]);
    for (round, text) in ["one\n", "two\n", &"long line\n".repeat(20_000)].iter().enumerate() {
        std::fs::write(repo.join(format!("f{round}.txt")), text).unwrap();
        std::fs::write(repo.join("shared.txt"), format!("{round}\n")).unwrap();
        make(&["add", "-A"]);
        make(&["commit", "-q", "-m", "work"]);
    }
    make(&["tag", "-a", "-m", "release", "v1"]);
    make(&["repack", "-q", "-a", "-d"]);
    std::fs::write(repo.join("loose.txt"), "loose\n").unwrap();
    make(&["add", "-A"]);
    assert!(every_object_hashes_to_its_id(&isolated, &repo) >= 12);
}

#[test]
fn an_id_names_the_blob_of_its_own_content_only() {
    let isolated = Isolated::new("object-hash-names").unwrap();
    let env = isolated.sandbox().env().os_variables().clone();
    for format in ["sha1", "sha256"] {
        let repo = isolated.folder(format).unwrap();
        support::fixture_git(&env, &repo, &["init", "-q", &format!("--object-format={format}")], &[]);
        for content in ["", "one\n"] {
            std::fs::write(repo.join("file"), content).unwrap();
            let id = support::fixture_git(&env, &repo, &["hash-object", "file"], &[]);
            assert!(names_blob(id.trim(), content.as_bytes()), "{format} {content:?}");
            assert!(!names_blob(id.trim(), b"other"), "{format} {content:?}");
        }
    }
}
