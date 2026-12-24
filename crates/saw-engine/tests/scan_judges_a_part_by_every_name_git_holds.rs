//! Tests that a scan of a folder or a file of a repository, and of the repositories below one, judges every file git tracks in the
//! places it covers, whatever name the disk shows there.

#[allow(dead_code)]
mod support {
    pub mod judged_scans;
    pub mod names_sharing_a_place;
    pub mod real_repositories;
}

use std::fs;
use std::path::Path;

use saw_model::judgement::Outcome;
use saw_platform::sandbox::Isolated;
use support::judged_scans::{loader_line, repository, scanned};
use support::names_sharing_a_place::{paths_found, stored_and_checked_out, takes_two_names_for_one};
use support::real_repositories::{committed, git, stored};

const CLEAN: &str = "module.exports = 1;\n";

/// Check that a scan of each part names the payload: every part on a disk that takes the names for one, else the parts that hold it.
fn found_from_each_part(isolated: &Isolated, repo: &Path, payload: &str, parts: &[&str]) {
    for part in parts {
        let judged = scanned(isolated, &repo.join(part));
        let expected = takes_two_names_for_one(repo) || Path::new(payload).starts_with(part);
        assert_eq!((judged.outcome() == Outcome::Infected, paths_found(&judged).contains(&payload.to_string())), (expected, expected), "{payload} from {part}: {:?}", judged.error());
    }
}

#[test]
fn a_folder_or_a_file_scanned_by_itself_gives_the_payload_that_shares_its_place() {
    let names = ["src/LIB/a.js", "src/lib/a.js"];
    for payload in names {
        let isolated = Isolated::new("part-shares").unwrap();
        let repo = repository(&isolated);
        stored_and_checked_out(&isolated, &repo, &names.map(|name| (name, if name == payload { loader_line() } else { CLEAN.into() })).each_ref().map(|(name, text)| (*name, text.as_str())));
        found_from_each_part(&isolated, &repo, payload, &["src", "src/LIB", "src/lib", "src/LIB/a.js", "src/lib/a.js"]);
    }
}

#[test]
fn a_folder_a_file_has_the_place_of_is_judged_from_its_name_and_from_the_files() {
    let isolated = Isolated::new("part-replaced").unwrap();
    let repo = repository(&isolated);
    stored_and_checked_out(&isolated, &repo, &[("src/KIT/a.js", &loader_line()), ("src/kit", CLEAN)]);
    found_from_each_part(&isolated, &repo, "src/KIT/a.js", &["src", "src/KIT", "src/kit"]);
}

#[test]
fn a_payload_whose_place_another_kind_of_file_has_is_found_when_the_folder_above_is_spelled_two_ways_too() {
    let layouts = [
        ("file", "SRC/kit/a.js", "src/KIT", ["", "SRC", "SRC/kit"]),
        ("file-by-its-name", "aa/BB/AA/y.js", "aa/Bb/AA", ["", "aa", "aa/BB/AA"]),
        ("folder", "BIN/kit.js", "bin/KIT.js/x.txt", ["", "BIN", "BIN/kit.js"]),
        ("file-a-third-way", "aa/kit/a.js", "aa/KIT", ["", "aa", "aa/kit"]),
        ("folder-a-third-way", "aa/kit.js", "aa/KIT.js/x.txt", ["", "aa", "aa/kit.js"]),
    ];
    for (name, payload, other, parts) in layouts {
        let isolated = Isolated::new(&format!("part-{name}-above")).unwrap();
        let repo = repository(&isolated);
        fs::create_dir_all(repo.join("aa/BB")).unwrap();
        committed(&isolated, &repo, &[("aa/BB/kept.js", CLEAN)], "first");
        stored_and_checked_out(&isolated, &repo, &[("AA/z.txt", CLEAN)]);
        stored_and_checked_out(&isolated, &repo, &[(payload, &loader_line()), (other, CLEAN)]);
        found_from_each_part(&isolated, &repo, payload, &parts);
        let below = repo.join("packages/kit");
        fs::create_dir_all(&below).unwrap();
        git(&isolated, &below, &["init", "-q", "-b", "main"]);
        stored_and_checked_out(&isolated, &below, &[(payload, &loader_line()), (other, CLEAN)]);
        found_from_each_part(&isolated, &repo, &format!("packages/kit/{payload}"), &[""]);
    }
}

#[test]
fn a_folder_a_repository_of_its_own_has_the_place_of_is_judged_under_a_folder_spelled_two_ways() {
    let isolated = Isolated::new("part-behind-a-submodule").unwrap();
    let repo = repository(&isolated);
    stored_and_checked_out(&isolated, &repo, &[("SRC/z.txt", CLEAN), ("src/KIT/a.js", &loader_line())]);
    let submodule = "1234567890123456789012345678901234567890";
    git(&isolated, &repo, &["-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", &format!("160000,{submodule},src/kit")]);
    if takes_two_names_for_one(&repo) {
        fs::remove_dir_all(repo.join("src/KIT")).unwrap();
    }
    fs::create_dir_all(repo.join("src/kit")).unwrap();
    git(&isolated, &repo.join("src/kit"), &["init", "-q", "-b", "main"]);
    let judged = scanned(&isolated, &repo);
    assert!(paths_found(&judged).contains(&"src/KIT/a.js".to_string()), "{:?}", judged.error());
}

#[test]
fn a_folder_left_out_by_name_is_judged_by_every_name_git_holds_when_it_is_the_one_scanned() {
    for left_out in ["dist", "build", "node_modules"] {
        let isolated = Isolated::new(&format!("part-left-out-{left_out}")).unwrap();
        let repo = repository(&isolated);
        let other = left_out.to_uppercase();
        let (payload, beside) = (format!("{left_out}/A.js"), format!("{left_out}/a.js"));
        let above = format!("pkg/{payload}");
        stored_and_checked_out(&isolated, &repo, &[(&format!("{other}/b.js"), CLEAN), (&payload, &loader_line()), (&beside, CLEAN)]);
        found_from_each_part(&isolated, &repo, &payload, &["", left_out]);
        stored_and_checked_out(&isolated, &repo, &[(&format!("pkg/{other}/b.js"), CLEAN), (&above, &loader_line()), (&format!("pkg/{beside}"), CLEAN)]);
        assert_eq!(paths_found(&scanned(&isolated, &repo.join("pkg"))).contains(&above), takes_two_names_for_one(&repo), "{left_out} below the folder scanned");
    }
}

#[test]
fn a_name_that_differs_by_a_character_the_disk_ignores_is_judged_from_each_part() {
    for (payload, other, parts) in [("src/run.js", "src/run\u{200c}.js", ["src", "src/run.js"]), ("lib/a.js", "lib\u{200c}/a.js", ["lib", "lib/a.js"])] {
        let isolated = Isolated::new("part-ignored-character").unwrap();
        let repo = repository(&isolated);
        stored_and_checked_out(&isolated, &repo, &[(payload, &loader_line()), (other, CLEAN)]);
        for part in parts {
            assert!(paths_found(&scanned(&isolated, &repo.join(part))).contains(&payload.to_string()), "{payload} from {part}");
        }
    }
}

#[test]
fn a_file_two_repositories_track_is_not_called_clean_when_another_has_its_place() {
    let isolated = Isolated::new("part-tracked-twice").unwrap();
    let repo = repository(&isolated);
    stored_and_checked_out(&isolated, &repo, &[("kit/A.js", CLEAN)]);
    let below = repo.join("kit");
    git(&isolated, &below, &["init", "-q", "-b", "main"]);
    stored_and_checked_out(&isolated, &below, &[("A.js", &loader_line()), ("a.js", CLEAN)]);
    let judged = scanned(&isolated, &repo);
    assert_ne!(judged.outcome(), Outcome::Clean);
    assert!(judged.outcome() == Outcome::Infected || judged.error().is_some());
}

#[cfg(unix)]
#[test]
fn a_folder_a_link_has_the_place_of_is_judged_from_the_link() {
    let isolated = Isolated::new("part-behind-a-link").unwrap();
    let repo = repository(&isolated);
    stored_and_checked_out(&isolated, &repo, &[("src/KIT/a.js", &loader_line()), ("other/b.js", CLEAN)]);
    let target = stored(&isolated, &repo, "../other");
    git(&isolated, &repo, &["-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", &format!("120000,{target},src/kit")]);
    if takes_two_names_for_one(&repo) {
        fs::remove_dir_all(repo.join("src/KIT")).unwrap();
    }
    std::os::unix::fs::symlink("../other", repo.join("src/kit")).unwrap();
    found_from_each_part(&isolated, &repo, "src/KIT/a.js", &["src", "src/KIT", "src/kit"]);
}

#[test]
fn a_repository_with_no_index_is_judged_by_its_last_commit_and_a_damaged_one_is_not_called_clean() {
    for damaged in [false, true] {
        let isolated = Isolated::new(&format!("part-index-{damaged}")).unwrap();
        let repo = repository(&isolated);
        stored_and_checked_out(&isolated, &repo, &[("src/A.js", &loader_line()), ("src/a.js", CLEAN)]);
        let index = repo.join(".git/index");
        if damaged { fs::write(&index, "broken").unwrap() } else { fs::remove_file(&index).unwrap() }
        found_from_each_part(&isolated, &repo, "src/A.js", &["", "src", "src/A.js"]);
        assert_eq!(scanned(&isolated, &repo.join("src")).error().is_some(), damaged && takes_two_names_for_one(&repo));
    }
}

#[test]
fn a_repository_below_the_one_scanned_is_judged_by_its_own_git() {
    let isolated = Isolated::new("part-below").unwrap();
    let repo = repository(&isolated);
    let below = repo.join("packages/kit");
    fs::create_dir_all(&below).unwrap();
    git(&isolated, &below, &["init", "-q", "-b", "main"]);
    committed(&isolated, &below, &[("index.js", CLEAN)], "first");
    stored_and_checked_out(&isolated, &below, &[("src/A.js", &loader_line()), ("src/a.js", CLEAN)]);
    found_from_each_part(&isolated, &repo, "packages/kit/src/A.js", &[""]);
    found_from_each_part(&isolated, &below, "src/A.js", &["", "src", "src/a.js"]);
}

#[test]
fn a_part_with_nothing_bad_under_any_name_is_clean() {
    let isolated = Isolated::new("part-clean").unwrap();
    let repo = repository(&isolated);
    stored_and_checked_out(&isolated, &repo, &[("src/LIB/a.js", CLEAN), ("src/lib/a.js", "module.exports = 2;\n")]);
    let copied = repo.join("copied");
    fs::create_dir_all(&copied).unwrap();
    fs::write(copied.join(".git"), "gitdir: ../nowhere\n").unwrap();
    fs::write(copied.join("a.js"), CLEAN).unwrap();
    for part in ["", "src", "src/lib", "src/lib/a.js", "copied/a.js"] {
        assert_eq!(scanned(&isolated, &repo.join(part)).outcome(), Outcome::Clean, "{part}");
    }
}
