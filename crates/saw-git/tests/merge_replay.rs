//! Tests that replaying a merge changes none of the scanned repository's files, copies every object
//! it stores, and writes the tree git's own merge writes.

#![cfg(unix)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use saw_git::history::GitHistory;
use saw_git::history::copied_store::CopyLimits;
use saw_git::history::shared_copies::SharedCopies;
use saw_git::history::reads::HistoryReads;
use saw_git::merge::{CLEAN_DEVIATION, Limits, MergeChecks, MergeEvidence, ReadBudget, merge_evidence};
use saw_git::{Folders, Git};
use saw_platform::files::storage_reads::{StorageReads, SystemStorage};
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::scratch::{ReleaseOnDrop, Scratch};
use saw_utils::patterns::PatternError;

mod support;

const LONG_AGO: Duration = Duration::from_secs(1_000_000_000);

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

/// Give a git that runs the real one, except that it fails every command naming one subcommand.
fn failing(isolated: &Isolated, git: &Git, subcommand: &str) -> Git {
    let real = git.program.clone().unwrap();
    let program = isolated.folder(&format!("failing-{subcommand}")).unwrap().join("git");
    let script = format!("#!/bin/sh\nfor word in \"$@\"; do [ \"$word\" = {subcommand} ] && exit 1; done\nexec '{}' \"$@\"\n", real.display());
    fs::write(&program, script).unwrap();
    fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    Git { program: Some(program), ..git.clone() }
}

fn no_loader(_hunk: &str) -> Result<Option<String>, PatternError> {
    Ok(None)
}

fn evil_line(_path: &str, hunk: &str, _before: &str) -> Result<Option<String>, PatternError> {
    Ok(hunk.contains("evil").then(|| "evil line".to_string()))
}

/// Read one merge the way a history scan does and give its flagged paths and notices.
fn read_merge(isolated: &Isolated, git: &Git, repo: &Path, merge: &str) -> (BTreeMap<String, String>, Vec<String>) {
    read_merge_within(isolated, git, repo, merge, None)
}

/// Read one merge the way a history scan does, its copy held within limits when given.
fn read_merge_within(isolated: &Isolated, git: &Git, repo: &Path, merge: &str, limits: Option<CopyLimits>) -> (BTreeMap<String, String>, Vec<String>) {
    read_merge_in(isolated.sandbox().scratch(), git, repo, merge, limits)
}

/// Read one merge the way a history scan does, in a given run's scratch area.
fn read_merge_in(scratch: &Scratch, git: &Git, repo: &Path, merge: &str, limits: Option<CopyLimits>) -> (BTreeMap<String, String>, Vec<String>) {
    let history = GitHistory::new(repo, git, None, scratch);
    let history = match limits {
        Some(limits) => history.copying_within(limits),
        None => history,
    };
    let replay = history.replay().unwrap_or_else(|_| panic!("no replay"));
    let limits = Limits::default();
    let checks = MergeChecks { loader: &no_loader, obfuscation: &evil_line, payload: None, limits: &limits, judged: None };
    let notices = RefCell::new(Vec::new());
    let read: MergeEvidence<()> =
        merge_evidence(&history, merge, Some(replay.as_ref()), &checks, &ReadBudget::new(&limits), &|notice| notices.borrow_mut().push(notice)).unwrap();
    (read.flagged.into_iter().map(|(path, why)| (path.with_surrogates_replaced(), why)).collect(), notices.into_inner())
}
/// Build a repository whose merge brings in a line neither parent wrote, and give the merge and its parents.
fn evil_merge(isolated: &Isolated, git: &Git, name: &str) -> (PathBuf, String, String, String) {
    let repo = merged(isolated, git, name, "sha1", &[("a.txt", "a\n")], &[("b.txt", "b\n")], &[("c.txt", "c\n")]);
    fs::write(repo.join("c.txt"), "c\nevil\n").unwrap();
    make(git, &repo, &["commit", "-q", "-a", "--amend", "--no-edit"]);
    let (first, second) = parents(git, &repo);
    let merge = make(git, &repo, &["rev-parse", "HEAD"]);
    (repo, merge, first, second)
}

fn make(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[])
}

fn commit(git: &Git, repo: &Path, files: &[(&str, &str)]) -> String {
    for (rel, text) in files {
        fs::write(repo.join(rel), text).unwrap();
    }
    make(git, repo, &["add", "-A"]);
    make(git, repo, &["commit", "-q", "-m", "work"]);
    make(git, repo, &["rev-parse", "HEAD"])
}

/// Build a repository whose side branch and main both change it, merged into main by git.
fn merged(isolated: &Isolated, git: &Git, name: &str, format: &str, base: &[(&str, &str)], side: &[(&str, &str)], main: &[(&str, &str)]) -> PathBuf {
    let repo = isolated.folder(name).unwrap();
    make(git, &repo, &["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    commit(git, &repo, base);
    make(git, &repo, &["checkout", "-q", "-b", "side"]);
    commit(git, &repo, side);
    make(git, &repo, &["checkout", "-q", "main"]);
    commit(git, &repo, main);
    make(git, &repo, &["merge", "-q", "--no-ff", "-m", "merge", "side"]);
    repo
}

fn files_under(folder: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() { files_under(&path, found) } else { found.push(path) }
    }
}

/// Set every file under the objects folder to a time long ago, and read back each one's size and time.
fn aged_objects(repo: &Path) -> BTreeMap<PathBuf, (u64, u128)> {
    let mut files = Vec::new();
    files_under(&repo.join(".git").join("objects"), &mut files);
    for file in &files {
        File::open(file).unwrap().set_modified(SystemTime::UNIX_EPOCH + LONG_AGO).unwrap();
    }
    stamps(repo)
}

fn stamps(repo: &Path) -> BTreeMap<PathBuf, (u64, u128)> {
    let mut files = Vec::new();
    files_under(&repo.join(".git").join("objects"), &mut files);
    let stamp = |file: &PathBuf| {
        let meta = fs::metadata(file).unwrap();
        (meta.len(), meta.modified().unwrap().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos())
    };
    files.into_iter().map(|file| (file.clone(), stamp(&file))).collect()
}

fn parents(git: &Git, repo: &Path) -> (String, String) {
    (make(git, repo, &["rev-parse", "HEAD^1"]), make(git, repo, &["rev-parse", "HEAD^2"]))
}

#[test]
fn replaying_a_merge_the_repository_already_holds_leaves_its_object_files_untouched() {
    let isolated = Isolated::new("merge-replay-untouched").unwrap();
    let git = git_in(&isolated);
    let mut touched = Vec::new();
    for packed in [false, true] {
        let name = if packed { "packed" } else { "loose" };
        let repo = merged(&isolated, &git, name, "sha1", &[("a.txt", "a\n")], &[("b.txt", "b\n")], &[("c.txt", "c\n")]);
        if packed {
            make(&git, &repo, &["repack", "-q", "-a", "-d"]);
            make(&git, &repo, &["prune-packed"]);
        }
        let before = aged_objects(&repo);
        let (first, second) = parents(&git, &repo);
        let history = GitHistory::new(&repo, &git, None, isolated.sandbox().scratch());
        let replay = history.replay().unwrap_or_else(|_| panic!("{name}: no replay"));
        let merge = replay.merge_tree(&first, &second).unwrap_or_else(|| panic!("{name}: no merge"));
        assert_eq!(merge.tree, make(&git, &repo, &["rev-parse", "HEAD^{tree}"]), "{name}");
        let merge_commit = make(&git, &repo, &["rev-parse", "HEAD"]);
        assert_eq!(replay.objects().changed_paths(&merge.tree, &merge_commit, "AM"), Some(Default::default()), "{name}");
        drop(replay);
        let after = stamps(&repo);
        touched.extend(before.keys().filter(|file| after.get(*file) != before.get(*file)).map(|file| format!("{name}: {}", file.display())));
        assert_eq!(after.len(), before.len(), "{name}");
    }
    assert_eq!(touched, Vec::<String>::new());
}

#[test]
fn a_content_merge_writes_the_tree_gits_own_merge_writes() {
    let isolated = Isolated::new("merge-replay-content").unwrap();
    let git = git_in(&isolated);
    for format in ["sha1", "sha256"] {
        let lines = "1\n2\n3\n4\n5\n6\n";
        let repo = merged(&isolated, &git, format, format, &[("s.txt", lines)], &[("s.txt", "1 side\n2\n3\n4\n5\n6\n")], &[("s.txt", "1\n2\n3\n4\n5\n6 main\n")]);
        let (first, second) = parents(&git, &repo);
        let history = GitHistory::new(&repo, &git, None, isolated.sandbox().scratch());
        let replay = history.replay().unwrap_or_else(|_| panic!("{format}: no replay"));
        let merge = replay.merge_tree(&first, &second).unwrap_or_else(|| panic!("{format}: no merge"));
        assert_eq!(merge.tree, make(&git, &repo, &["merge-tree", "--write-tree", &first, &second]), "{format}");
        assert!(merge.conflicted.is_empty(), "{format}");
        let side_blob = make(&git, &repo, &["rev-parse", &format!("{second}:s.txt")]);
        assert_eq!(replay.objects().blob_text(&side_blob).as_deref(), Some("1 side\n2\n3\n4\n5\n6\n"), "{format}");
    }
}

fn criss_cross(isolated: &Isolated, git: &Git) -> (PathBuf, String, String, String) {
    let repo = isolated.folder("criss-cross").unwrap();
    make(git, &repo, &["init", "-q", "-b", "main"]);
    let edit = |find: &str, line: &str| {
        let text = fs::read_to_string(repo.join("f")).unwrap().replace(&format!("{find}\n"), &format!("{line}\n"));
        commit(git, &repo, &[("f", text.as_str())]);
    };
    commit(git, &repo, &[("f", "1\n2\n3\n4\n5\n6\n7\n8\n9\n")]);
    make(git, &repo, &["checkout", "-q", "-b", "x"]);
    edit("1", "1x");
    make(git, &repo, &["checkout", "-q", "main"]);
    edit("9", "9m");
    make(git, &repo, &["checkout", "-q", "-b", "y", "main"]);
    make(git, &repo, &["merge", "-q", "--no-edit", "x"]);
    edit("5", "5y");
    make(git, &repo, &["checkout", "-q", "x"]);
    make(git, &repo, &["merge", "-q", "--no-edit", "main"]);
    edit("3", "3x");
    make(git, &repo, &["checkout", "-q", "y"]);
    edit("7", "7y");
    make(git, &repo, &["checkout", "-q", "x"]);
    make(git, &repo, &["merge", "-q", "--no-edit", "y"]);
    let (first, second) = parents(git, &repo);
    let merge = make(git, &repo, &["rev-parse", "HEAD"]);
    (repo, merge, first, second)
}

#[test]
fn a_copy_replays_a_criss_cross_merge_as_git_does() {
    let isolated = Isolated::new("merge-replay-criss-cross").unwrap();
    let git = git_in(&isolated);
    let (repo, _merge, first, second) = criss_cross(&isolated, &git);
    assert_eq!(make(&git, &repo, &["merge-base", "--all", &first, &second]).lines().count(), 2);
    let history = GitHistory::new(&repo, &git, None, isolated.sandbox().scratch());
    let replay = history.replay().unwrap_or_else(|_| panic!("no replay"));
    let clean = replay.merge_tree(&first, &second).unwrap_or_else(|| panic!("no merge"));
    assert_eq!(clean.tree, make(&git, &repo, &["merge-tree", "--write-tree", &first, &second]));
    assert_eq!(replay.notices(), Vec::<String>::new());
}

#[test]
fn hidden_refs_leave_the_copy_whole_and_the_merge_flagged() {
    let isolated = Isolated::new("merge-replay-hidden-refs").unwrap();
    let git = git_in(&isolated);
    for setting in ["transfer.hideRefs", "uploadpack.hideRefs"] {
        let (repo, merge, _, _) = evil_merge(&isolated, &git, setting);
        make(&git, &repo, &["config", setting, "refs"]);
        let (flagged, notices) = read_merge(&isolated, &git, &repo, &merge);
        assert_eq!(flagged.get("c.txt").map(String::as_str), Some(CLEAN_DEVIATION), "{setting}");
        assert_eq!(notices, Vec::<String>::new(), "{setting}");
    }
}

#[test]
fn a_merge_no_ref_reaches_is_replayed_from_the_copy() {
    let isolated = Isolated::new("merge-replay-dangling").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, _, _) = evil_merge(&isolated, &git, "dangling");
    make(&git, &repo, &["reset", "-q", "--hard", "HEAD^1"]);
    make(&git, &repo, &["reflog", "expire", "--expire=now", "--all"]);
    assert!(make(&git, &repo, &["fsck", "--unreachable", "--no-reflogs"]).contains(&merge));
    let (flagged, notices) = read_merge(&isolated, &git, &repo, &merge);
    assert_eq!(flagged.get("c.txt").map(String::as_str), Some(CLEAN_DEVIATION));
    assert_eq!(notices, Vec::<String>::new());
}

#[test]
fn a_copy_that_fails_borrows_the_objects_in_place_with_one_notice_and_the_same_findings() {
    let isolated = Isolated::new("merge-replay-copy-fails").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, _, _) = evil_merge(&isolated, &git, "copied");
    let (copied, none) = read_merge(&isolated, &git, &repo, &merge);
    assert_eq!(none, Vec::<String>::new());
    let (borrowed, notices) = read_merge(&isolated, &failing(&isolated, &git, "index-pack"), &repo, &merge);
    assert_eq!(borrowed, copied);
    assert_eq!(notices.len(), 1);
    assert!(notices[0].contains("could not be copied") && notices[0].contains("borrowing them in place"), "{}", notices[0]);
    assert_eq!(copied.get("c.txt").map(String::as_str), Some(CLEAN_DEVIATION));
}

#[test]
fn a_merge_git_cannot_replay_from_a_whole_copy_is_read_against_its_first_parent_as_before() {
    let isolated = Isolated::new("merge-replay-unreplayed").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, _, _) = evil_merge(&isolated, &git, "unreplayed");
    let (flagged, notices) = read_merge(&isolated, &failing(&isolated, &git, "merge-tree"), &repo, &merge);
    assert_eq!(notices, Vec::<String>::new());
    assert!(flagged.contains_key("c.txt"));
}

#[test]
fn a_merge_made_after_the_copy_is_replayed_by_borrowing_the_objects_with_one_notice() {
    let isolated = Isolated::new("merge-replay-after-copy").unwrap();
    let git = git_in(&isolated);
    let repo = merged(&isolated, &git, "later", "sha1", &[("a.txt", "a\n")], &[("b.txt", "b\n")], &[("c.txt", "c\n")]);
    let (first, second) = parents(&git, &repo);
    let history = GitHistory::new(&repo, &git, None, isolated.sandbox().scratch());
    let replay = history.replay().unwrap_or_else(|_| panic!("no replay"));
    assert!(replay.merge_tree(&first, &second).is_some());
    assert_eq!(replay.notices(), Vec::<String>::new());
    make(&git, &repo, &["checkout", "-q", "side"]);
    commit(&git, &repo, &[("d.txt", "d\n")]);
    make(&git, &repo, &["checkout", "-q", "main"]);
    commit(&git, &repo, &[("e.txt", "e\n")]);
    make(&git, &repo, &["merge", "-q", "--no-ff", "-m", "again", "side"]);
    let (later_first, later_second) = parents(&git, &repo);
    let later = replay.merge_tree(&later_first, &later_second).unwrap_or_else(|| panic!("no later merge"));
    assert_eq!(later.tree, make(&git, &repo, &["rev-parse", "HEAD^{tree}"]));
    let notices = replay.notices();
    assert_eq!(notices.len(), 1);
    assert!(notices[0].contains("the copy could not replay") && notices[0].contains("borrowing them in place"), "{}", notices[0]);
}

/// Write an object to a loose file under an id.
fn write_loose(repo: &Path, oid: &str, kind: &str, content: &[u8]) {
    let folder = repo.join(".git").join("objects").join(&oid[..2]);
    fs::create_dir_all(&folder).unwrap();
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(format!("{kind} {}\0", content.len()).as_bytes()).unwrap();
    encoder.write_all(content).unwrap();
    let path = folder.join(&oid[2..]);
    let _ = fs::remove_file(&path);
    fs::write(path, encoder.finish().unwrap()).unwrap();
}

/// Write a second pack holding one blob under an id, whatever its bytes hash to.
fn write_forged_pack(repo: &Path, oid: &str, content: &[u8]) {
    let id: Vec<u8> = (0..oid.len()).step_by(2).map(|at| u8::from_str_radix(&oid[at..at + 2], 16).unwrap()).collect();
    let trailer = vec![0xab; id.len()];
    let mut pack = b"PACK\0\0\0\x02\0\0\0\x01".to_vec();
    let mut size = content.len();
    pack.push(0x30 | (size & 0x0f) as u8);
    size >>= 4;
    while size > 0 {
        *pack.last_mut().unwrap() |= 0x80;
        pack.push((size & 0x7f) as u8);
        size >>= 7;
    }
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(content).unwrap();
    pack.extend(encoder.finish().unwrap());
    pack.extend(&trailer);
    let mut index = b"\xfftOc\0\0\0\x02".to_vec();
    for byte in 0..=255u8 {
        index.extend(u32::from(byte >= id[0]).to_be_bytes());
    }
    index.extend(&id);
    index.extend(0u32.to_be_bytes());
    index.extend(12u32.to_be_bytes());
    index.extend(&trailer);
    index.extend(&trailer);
    let folder = repo.join(".git").join("objects").join("pack");
    fs::write(folder.join("pack-forged.pack"), pack).unwrap();
    fs::write(folder.join("pack-forged.idx"), index).unwrap();
}

/// Build a merge that brings in loader.js, packed or loose, and give the repository, the merge and the blob's id.
fn loader_merge(isolated: &Isolated, git: &Git, name: &str, format: &str, packed: bool) -> (PathBuf, String, String) {
    let repo = merged(isolated, git, name, format, &[("a.txt", "a\n")], &[("b.txt", "b\n")], &[("c.txt", "c\n")]);
    fs::write(repo.join("loader.js"), "quiet(1);\n").unwrap();
    make(git, &repo, &["add", "loader.js"]);
    make(git, &repo, &["commit", "-q", "--amend", "--no-edit"]);
    if packed {
        make(git, &repo, &["repack", "-q", "-a", "-d"]);
        make(git, &repo, &["prune-packed"]);
    }
    let merge = make(git, &repo, &["rev-parse", "HEAD"]);
    let blob = make(git, &repo, &["rev-parse", "HEAD:loader.js"]);
    (repo, merge, blob)
}

/// Check what a replay reads for a blob and a merge, and the notices it leaves.
fn replay_reads_as_in_place(isolated: &Isolated, git: &Git, repo: &Path, merge: &str, blob: &str, borrows: bool, label: &str) {
    let in_place = make(git, repo, &["cat-file", "blob", blob]);
    let history = GitHistory::new(repo, git, None, isolated.sandbox().scratch());
    let replay = history.replay().unwrap_or_else(|_| panic!("{label}: no replay"));
    let (first, second) = parents(git, repo);
    assert!(replay.merge_tree(&first, &second).is_some(), "{label}");
    let notices = replay.notices();
    assert_eq!(notices.len(), usize::from(borrows), "{label}");
    assert!(notices.iter().all(|notice| notice.contains("could not be copied")), "{label}: {notices:?}");
    if !borrows {
        assert_eq!(replay.objects().blob_text(blob).map(|text| text.trim_end().to_string()), Some(in_place), "{label}");
    }
    let (copied, notices) = read_merge(isolated, git, repo, merge);
    let (borrowed, _) = read_merge(isolated, &failing(isolated, git, "index-pack"), repo, merge);
    assert_eq!(notices.len(), usize::from(borrows), "{label}");
    assert_eq!(copied, borrowed, "{label}");
}

#[test]
fn a_loose_forged_copy_over_a_packed_object_is_read_as_git_reads_it_in_place() {
    let isolated = Isolated::new("merge-replay-forged-loose").unwrap();
    let git = git_in(&isolated);
    for format in ["sha1", "sha256"] {
        let (repo, merge, blob) = loader_merge(&isolated, &git, &format!("loose-{format}"), format, true);
        write_loose(&repo, &blob, "blob", b"marked_loader(evil);\n");
        assert_eq!(make(&git, &repo, &["cat-file", "blob", &blob]), "marked_loader(evil);", "{format}");
        replay_reads_as_in_place(&isolated, &git, &repo, &merge, &blob, true, format);
        let (repo, merge, blob) = loader_merge(&isolated, &git, &format!("only-{format}"), format, false);
        write_loose(&repo, &blob, "blob", b"marked_loader(evil);\n");
        replay_reads_as_in_place(&isolated, &git, &repo, &merge, &blob, false, &format!("{format}, the one copy forged"));
    }
}

#[test]
fn a_forged_copy_in_a_second_pack_is_read_as_git_reads_it_in_place() {
    let isolated = Isolated::new("merge-replay-forged-pack").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, blob) = loader_merge(&isolated, &git, "second-pack", "sha1", true);
    write_forged_pack(&repo, &blob, b"evil(1);\n");
    replay_reads_as_in_place(&isolated, &git, &repo, &merge, &blob, true, "second pack");
}

/// Read a merge from a copy, check the object files keep their times, and check the findings equal those read by borrowing.
fn copied_leaving_the_objects_untouched(isolated: &Isolated, git: &Git, repo: &Path, merge: &str, label: &str) {
    let before = aged_objects(repo);
    let (copied, notices) = read_merge(isolated, git, repo, merge);
    assert_eq!(notices, Vec::<String>::new(), "{label}");
    assert_eq!(stamps(repo), before, "{label}");
    let (borrowed, _) = read_merge(isolated, &failing(isolated, git, "index-pack"), repo, merge);
    assert_eq!(copied, borrowed, "{label}");
}

/// Copy a repository's one pack under a second name.
fn pack_again(repo: &Path) {
    let folder = repo.join(".git").join("objects").join("pack");
    let pack = fs::read_dir(&folder).unwrap().map(|entry| entry.unwrap().path()).find(|path| path.extension().is_some_and(|extension| extension == "pack")).unwrap();
    fs::copy(&pack, folder.join("pack-again.pack")).unwrap();
    fs::copy(pack.with_extension("idx"), folder.join("pack-again.idx")).unwrap();
}

#[test]
fn objects_stored_both_loose_and_packed_as_the_same_bytes_are_copied() {
    let isolated = Isolated::new("merge-replay-loose-and-packed").unwrap();
    let git = git_in(&isolated);
    for format in ["sha1", "sha256"] {
        let (repo, merge, _) = loader_merge(&isolated, &git, &format!("both-{format}"), format, false);
        make(&git, &repo, &["repack", "-q", "-a"]);
        copied_leaving_the_objects_untouched(&isolated, &git, &repo, &merge, format);
    }
}

#[test]
fn objects_stored_in_two_packs_as_the_same_bytes_are_copied() {
    let isolated = Isolated::new("merge-replay-two-packs").unwrap();
    let git = git_in(&isolated);
    for format in ["sha1", "sha256"] {
        let (repo, merge, _) = loader_merge(&isolated, &git, &format!("twice-{format}"), format, true);
        pack_again(&repo);
        copied_leaving_the_objects_untouched(&isolated, &git, &repo, &merge, format);
    }
}

/// Point a multi-pack index's entry for one object at where another object is stored.
fn misdirect_multi_pack_index(repo: &Path, oid: &str, other: &str) {
    let path = repo.join(".git").join("objects").join("pack").join("multi-pack-index");
    let mut bytes = fs::read(&path).unwrap();
    let word = |bytes: &[u8], at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let chunk = |bytes: &[u8], id: &[u8]| (0..=usize::from(bytes[6])).map(|row| 12 + row * 12).find(|row| &bytes[*row..*row + 4] == id).map(|row| u64::from_be_bytes(bytes[row + 4..row + 12].try_into().unwrap()) as usize).unwrap();
    let (fanout, ids, offsets) = (chunk(&bytes, b"OIDF"), chunk(&bytes, b"OIDL"), chunk(&bytes, b"OOFF"));
    let id_bytes = oid.len() / 2;
    let listed: Vec<String> = (0..word(&bytes, fanout + 255 * 4)).map(|at| bytes[ids + at * id_bytes..ids + (at + 1) * id_bytes].iter().map(|byte| format!("{byte:02x}")).collect()).collect();
    let (moved, target) = (listed.iter().position(|id| id == oid).unwrap(), listed.iter().position(|id| id == other).unwrap());
    let stored_at = bytes[offsets + target * 8..offsets + target * 8 + 8].to_vec();
    bytes[offsets + moved * 8..offsets + moved * 8 + 8].copy_from_slice(&stored_at);
    fs::write(&path, bytes).unwrap();
}

#[test]
fn a_duplicated_store_with_a_misleading_multi_pack_index_borrows_the_objects_with_the_same_findings() {
    let isolated = Isolated::new("merge-replay-misleading-midx").unwrap();
    let git = git_in(&isolated);
    for format in ["sha1", "sha256"] {
        let (repo, merge, blob) = loader_merge(&isolated, &git, &format!("midx-{format}"), format, true);
        pack_again(&repo);
        fs::write(repo.join("benign.js"), "quiet(0);\n").unwrap();
        let benign = make(&git, &repo, &["hash-object", "-w", "benign.js"]);
        make(&git, &repo, &["tag", "benign", &benign]);
        make(&git, &repo, &["repack", "-q", "-d"]);
        make(&git, &repo, &["multi-pack-index", "write"]);
        misdirect_multi_pack_index(&repo, &blob, &benign);
        make(&git, &repo, &["config", "core.multiPackIndex", "false"]);
        replay_reads_as_in_place(&isolated, &git, &repo, &merge, &blob, true, format);
    }
}

#[test]
fn a_duplicate_copy_that_cannot_be_read_borrows_the_objects_with_the_same_findings() {
    let isolated = Isolated::new("merge-replay-unreadable-copy").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, blob) = loader_merge(&isolated, &git, "unreadable", "sha1", true);
    let folder = repo.join(".git").join("objects").join(&blob[..2]);
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join(&blob[2..]), b"not a compressed object").unwrap();
    replay_reads_as_in_place(&isolated, &git, &repo, &merge, &blob, true, "unreadable loose copy");
}

#[test]
fn an_uncompressed_pack_setting_does_not_reach_the_copy() {
    let isolated = Isolated::new("merge-replay-no-compression").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, _, _) = evil_merge(&isolated, &git, "uncompressed");
    make(&git, &repo, &["config", "pack.compression", "0"]);
    make(&git, &repo, &["config", "core.compression", "0"]);
    let limits = CopyLimits { most_bytes: 1 << 20, most_time: Duration::from_secs(60) };
    let (flagged, notices) = read_merge_within(&isolated, &git, &repo, &merge, Some(limits));
    assert_eq!(notices, Vec::<String>::new());
    assert_eq!(flagged.get("c.txt").map(String::as_str), Some(CLEAN_DEVIATION));
}

#[test]
fn a_huge_blob_past_the_copy_limit_borrows_the_objects_with_the_same_findings() {
    let isolated = Isolated::new("merge-replay-huge-blob").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, _, _) = evil_merge(&isolated, &git, "huge");
    let zeros = isolated.folder("zeros").unwrap().join("zeros");
    File::create(&zeros).unwrap().set_len(64 << 20).unwrap();
    make(&git, &repo, &["hash-object", "-w", &zeros.display().to_string()]);
    let (copied, none) = read_merge(&isolated, &git, &repo, &merge);
    assert_eq!(none, Vec::<String>::new());
    let limits = CopyLimits { most_bytes: 16 << 10, most_time: Duration::from_secs(60) };
    let (bounded, notices) = read_merge_within(&isolated, &git, &repo, &merge, Some(limits));
    assert_eq!(bounded, copied);
    assert_eq!(notices.len(), 1);
    assert!(notices[0].contains("outgrew the room it is given"), "{}", notices[0]);
}

#[test]
fn an_alternate_linked_to_the_root_folder_is_read_quickly() {
    let isolated = Isolated::new("merge-replay-root-alternate").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, _, _) = evil_merge(&isolated, &git, "root-alternate");
    let link = isolated.folder("links").unwrap().join("root");
    std::os::unix::fs::symlink("/", &link).unwrap();
    fs::write(repo.join(".git").join("objects").join("info").join("alternates"), format!("{}\n", link.display())).unwrap();
    let started = std::time::Instant::now();
    let (copied, notices) = read_merge(&isolated, &git, &repo, &merge);
    assert!(started.elapsed() < Duration::from_secs(30));
    let (borrowed, _) = read_merge(&isolated, &failing(&isolated, &git, "index-pack"), &repo, &merge);
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert!(notices[0].contains("git could not read every object"), "{}", notices[0]);
    assert_eq!(copied, borrowed);
}

/// Give a git that runs the real one, except that its index-pack refuses an object as part of a SHA-1 collision attack.
fn finding_a_collision(isolated: &Isolated, git: &Git, oid: &str) -> Git {
    let real = git.program.clone().unwrap();
    let program = isolated.folder("collision").unwrap().join("git");
    let refusal = format!("echo 'fatal: SHA-1 appears to be part of a collision attack: {oid}' >&2; exit 128");
    let script = format!("#!/bin/sh\nfor word in \"$@\"; do [ \"$word\" = index-pack ] && {{ {refusal}; }}; done\nexec '{}' \"$@\"\n", real.display());
    fs::write(&program, script).unwrap();
    fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    Git { program: Some(program), ..git.clone() }
}

#[test]
fn an_object_git_refuses_as_a_collision_attack_is_named_and_the_objects_are_borrowed() {
    let isolated = Isolated::new("merge-replay-collision").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, blob) = loader_merge(&isolated, &git, "collision", "sha1", false);
    let (copied, none) = read_merge(&isolated, &git, &repo, &merge);
    assert_eq!(none, Vec::<String>::new());
    let refusing = finding_a_collision(&isolated, &git, &blob);
    let (borrowed, notices) = read_merge(&isolated, &refusing, &repo, &merge);
    assert_eq!(borrowed, copied);
    let history = GitHistory::new(&repo, &refusing, None, isolated.sandbox().scratch());
    let replay = history.replay().unwrap_or_else(|_| panic!("no replay"));
    let (first, second) = parents(&git, &repo);
    assert!(replay.merge_tree(&first, &second).is_some());
    assert_eq!(replay.collision_attacks(), vec![blob.clone()]);
    assert_eq!(notices.len(), 1);
    assert!(notices[0].contains(&format!("git found {blob} to be part of a SHA-1 collision attack")), "{}", notices[0]);
}

#[test]
fn a_replace_ref_does_not_change_what_the_copy_holds() {
    let isolated = Isolated::new("merge-replay-replaced").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, blob) = loader_merge(&isolated, &git, "replaced", "sha1", false);
    let stand_in = isolated.folder("stand-in").unwrap().join("loader.js");
    fs::write(&stand_in, "replaced(1);\n").unwrap();
    let replacement = make(&git, &repo, &["hash-object", "-w", &stand_in.display().to_string()]);
    make(&git, &repo, &["replace", "-f", &blob, &replacement]);
    assert_eq!(make(&git, &repo, &["cat-file", "blob", &blob]), "replaced(1);");
    let history = GitHistory::new(&repo, &git, None, isolated.sandbox().scratch());
    let replay = history.replay().unwrap_or_else(|_| panic!("no replay"));
    let (first, second) = parents(&git, &repo);
    assert!(replay.merge_tree(&first, &second).is_some());
    assert_eq!(replay.notices(), Vec::<String>::new());
    assert_eq!(replay.objects().blob_text(&blob).as_deref(), Some("quiet(1);\n"));
    let (copied, notices) = read_merge(&isolated, &git, &repo, &merge);
    let (borrowed, _) = read_merge(&isolated, &failing(&isolated, &git, "index-pack"), &repo, &merge);
    assert_eq!(notices, Vec::<String>::new());
    assert_eq!(copied, borrowed);
}

#[test]
fn every_replay_in_a_scan_reads_one_copy_of_the_objects() {
    let isolated = Isolated::new("merge-replay-one-copy").unwrap();
    let git = git_in(&isolated);
    let (repo, _merge, _, _) = evil_merge(&isolated, &git, "one-copy");
    let (first, second) = parents(&git, &repo);
    let copies = SharedCopies::new(isolated.sandbox().scratch());
    let mut trees = Vec::new();
    for _round in 0..3 {
        let history = GitHistory::new(&repo, &git, None, isolated.sandbox().scratch()).sharing(Some(&copies));
        let replay = history.replay().unwrap_or_else(|_| panic!("no replay"));
        trees.push(replay.merge_tree(&first, &second).map(|merged| merged.tree));
        assert_eq!(replay.notices(), Vec::<String>::new());
    }
    assert_eq!(copies.copies_made(), 1);
    let history = GitHistory::new(&repo, &git, None, isolated.sandbox().scratch());
    let alone = history.replay().unwrap_or_else(|_| panic!("no replay"));
    assert!(trees[0].is_some());
    assert!(trees.iter().all(|tree| *tree == alone.merge_tree(&first, &second).map(|merged| merged.tree)));
}

/// Give a git that runs the real one, except that it trickles one byte at a time forever for the copy's read of every object.
fn trickling(isolated: &Isolated, git: &Git) -> Git {
    let real = git.program.clone().unwrap();
    let program = isolated.folder("trickling").unwrap().join("git");
    let script = format!("#!/bin/sh\nfor word in \"$@\"; do [ \"$word\" = --batch ] && while :; do printf a; sleep 0.2; done; done\nexec '{}' \"$@\"\n", real.display());
    fs::write(&program, script).unwrap();
    fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    Git { program: Some(program), ..git.clone() }
}

#[test]
fn a_store_of_deltas_past_its_size_bound_borrows_the_objects_with_the_same_findings() {
    let isolated = Isolated::new("merge-replay-deltas").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, _, _) = evil_merge(&isolated, &git, "deltas");
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut bytes: Vec<u8> = (0..8 << 20).map(|_| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as u8
    }).collect();
    make(&git, &repo, &["checkout", "-q", "-b", "variants"]);
    for round in 0..60 {
        bytes[round * 4096] ^= 1;
        fs::write(repo.join("variant.bin"), &bytes).unwrap();
        make(&git, &repo, &["add", "variant.bin"]);
        make(&git, &repo, &["commit", "-q", "-m", "variant"]);
        if round % 10 == 9 {
            make(&git, &repo, &["repack", "-a", "-d", "-f", "-q", "--threads=1", "--window=64", "--depth=64"]);
            make(&git, &repo, &["prune-packed"]);
        }
    }
    let (borrowed, _) = read_merge(&isolated, &failing(&isolated, &git, "index-pack"), &repo, &merge);
    let (bounded, notices) = read_merge(&isolated, &git, &repo, &merge);
    let stored: u64 = make(&git, &repo, &["cat-file", "--batch-all-objects", "--batch-check=%(objectsize:disk)"]).split_whitespace().map(|size| size.parse::<u64>().unwrap()).sum();
    assert!(stored < 16 << 20, "the variants were stored whole: {stored} bytes");
    assert_eq!(bounded, borrowed);
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert!(notices[0].contains("outgrew the room it is given"), "{}", notices[0]);
}

#[test]
fn a_copy_git_feeds_a_byte_at_a_time_stops_at_its_deadline() {
    let isolated = Isolated::new("merge-replay-trickle").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, _, _) = evil_merge(&isolated, &git, "trickle");
    let (borrowed, _) = read_merge(&isolated, &failing(&isolated, &git, "index-pack"), &repo, &merge);
    let limits = CopyLimits { most_bytes: 1 << 30, most_time: Duration::from_secs(2) };
    let started = std::time::Instant::now();
    let (stopped, notices) = read_merge_within(&isolated, &trickling(&isolated, &git), &repo, &merge, Some(limits));
    assert!(started.elapsed() < Duration::from_secs(6), "{:?}", started.elapsed());
    assert_eq!(stopped, borrowed);
    assert_eq!(notices.len(), 1);
}

#[test]
fn a_loose_folder_that_cannot_be_listed_borrows_the_objects_with_the_finding_and_a_notice() {
    use std::os::unix::fs::PermissionsExt;
    let isolated = Isolated::new("merge-replay-unlisted").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, _, _) = evil_merge(&isolated, &git, "unlisted");
    let blob = make(&git, &repo, &["rev-parse", "side:b.txt"]);
    let folder = repo.join(".git").join("objects").join(&blob[..2]);
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o300)).unwrap();
    let (flagged, notices) = read_merge(&isolated, &git, &repo, &merge);
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(flagged.get("c.txt").map(String::as_str), Some(CLEAN_DEVIATION));
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert!(notices[0].contains("borrowing them in place"), "{}", notices[0]);
}

#[test]
fn a_merge_of_unrelated_histories_is_read_as_before_with_no_notice() {
    let isolated = Isolated::new("merge-replay-unrelated").unwrap();
    let git = git_in(&isolated);
    let repo = isolated.folder("unrelated").unwrap();
    make(&git, &repo, &["init", "-q", "-b", "main"]);
    commit(&git, &repo, &[("a.txt", "a\n")]);
    make(&git, &repo, &["checkout", "-q", "--orphan", "other"]);
    make(&git, &repo, &["rm", "-q", "-rf", "."]);
    commit(&git, &repo, &[("b.txt", "b\n")]);
    make(&git, &repo, &["checkout", "-q", "main"]);
    make(&git, &repo, &["merge", "-q", "--no-ff", "--allow-unrelated-histories", "-m", "merge", "other"]);
    let merge = make(&git, &repo, &["rev-parse", "HEAD"]);
    let (borrowed, _) = read_merge(&isolated, &failing(&isolated, &git, "index-pack"), &repo, &merge);
    let (copied, notices) = read_merge(&isolated, &git, &repo, &merge);
    assert_eq!(copied, borrowed);
    assert_eq!(notices, Vec::<String>::new());
}

/// Storage with set free space and memory, kept in memory or not.
struct StandInStorage {
    free: Option<u64>,
    memory_backed: Option<bool>,
    memory: Option<u64>,
}

impl StorageReads for StandInStorage {
    fn available_bytes(&self, _folder: &Path) -> Option<u64> {
        self.free
    }

    fn is_memory_backed(&self, _folder: &Path) -> Option<bool> {
        self.memory_backed
    }

    fn available_memory_bytes(&self) -> Option<u64> {
        self.memory
    }
}

#[test]
fn a_copy_into_memory_is_held_to_a_share_of_the_memory_free_as_well() {
    let folder = Path::new("/scratch");
    let storage = |memory_backed, memory| StandInStorage { free: Some(4 << 30), memory_backed: Some(memory_backed), memory };
    let on_disk = CopyLimits::for_folder(folder, &storage(false, None)).map(|limits| limits.most_bytes);
    let in_memory = CopyLimits::for_folder(folder, &storage(true, Some(1 << 30))).map(|limits| limits.most_bytes);
    let in_plenty_of_memory = CopyLimits::for_folder(folder, &storage(true, Some(64 << 30))).map(|limits| limits.most_bytes);
    assert_eq!(on_disk, Some(1 << 30));
    assert_eq!(in_memory, Some(128 << 20));
    assert_eq!(in_plenty_of_memory, on_disk);
    assert_eq!(CopyLimits::for_folder(folder, &storage(true, None)), None);
    assert_eq!(CopyLimits::for_folder(folder, &StandInStorage { free: Some(4 << 30), memory_backed: None, memory: Some(1 << 30) }), None);
}

/// Give bytes that do not compress.
fn noise(length: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

#[test]
fn a_copy_past_the_memory_free_borrows_the_objects_with_the_same_findings() {
    let isolated = Isolated::new("merge-replay-memory").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, _, _) = evil_merge(&isolated, &git, "memory");
    let blob = isolated.file("noise/blob", &noise(256 << 10)).unwrap();
    make(&git, &repo, &["hash-object", "-w", &blob.display().to_string()]);
    let (copied, none) = read_merge(&isolated, &git, &repo, &merge);
    assert_eq!(none, Vec::<String>::new());
    let storage = StandInStorage { free: Some(1 << 40), memory_backed: Some(true), memory: Some(64 << 10) };
    let scratch = Scratch::new(isolated.folder("memory-temp").unwrap(), isolated.root().join("kept")).reading_storage_with(std::sync::Arc::new(storage));
    let _release = ReleaseOnDrop(&scratch);
    let (bounded, notices) = read_merge_in(&scratch, &git, &repo, &merge, None);
    assert_eq!(bounded, copied);
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert!(notices[0].contains("outgrew the room it is given"), "{}", notices[0]);
}

#[test]
fn a_scan_whose_temporary_folder_is_on_disk_copies_there_as_before() {
    let isolated = Isolated::new("merge-replay-disk-temp").unwrap();
    let git = git_in(&isolated);
    let (repo, merge, _, _) = evil_merge(&isolated, &git, "disk-temp");
    let (in_isolated, _) = read_merge(&isolated, &git, &repo, &merge);
    let room = saw_platform::sandbox::scratch::make_unique_folder(Path::new(env!("CARGO_TARGET_TMPDIR")), "disk-temp-").unwrap();
    let (temp, disk) = (room.join("temp"), room.join("disk"));
    fs::create_dir_all(&temp).unwrap();
    let scratch = Scratch::new(temp.clone(), room.join("kept")).with_disk_folder(disk.clone());
    let copies = SharedCopies::new(&scratch);
    let history = GitHistory::new(&repo, &git, None, &scratch).sharing(Some(&copies));
    let replay = history.replay().unwrap_or_else(|_| panic!("no replay"));
    let (first, second) = parents(&git, &repo);
    assert!(replay.merge_tree(&first, &second).is_some());
    assert_eq!(replay.notices(), Vec::<String>::new());
    let expected_home = if SystemStorage.is_memory_backed(&temp) == Some(true) { &disk } else { &temp };
    assert!(scratch.held().iter().all(|(path, _)| path.starts_with(expected_home)), "{:?}", scratch.held());
    drop(replay);
    drop(copies);
    let (in_disk_temp, notices) = read_merge_in(&scratch, &git, &repo, &merge, None);
    assert_eq!(notices, Vec::<String>::new());
    assert_eq!(in_disk_temp, in_isolated);
    assert_eq!(scratch.release(), Vec::<String>::new());
    fs::remove_dir_all(&room).unwrap();
}
