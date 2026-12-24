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
