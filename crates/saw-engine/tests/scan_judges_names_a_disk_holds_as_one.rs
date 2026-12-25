//! Tests that a scan judges every file git tracks where the disk takes two of their names for one, each under its own name.

#[allow(dead_code)]
mod support {
    pub mod judged_scans;
    pub mod names_sharing_a_place;
    pub mod real_repositories;
}

use std::fs;

use saw_engine::planner::{HeldApart, PlannedTarget};
use saw_engine::policy::Switches;
use saw_model::judgement::Outcome;
use saw_platform::sandbox::Isolated;
use support::judged_scans::{judged_under, loader_line, repository, scanned, scanned_with};
use support::names_sharing_a_place::{paths_found, stored_and_checked_out, takes_two_names_for_one};
use support::real_repositories::{as_typed, git, stored};

#[test]
fn a_payload_is_found_under_its_own_name_where_the_disk_shows_another_file_there() {
    let clean = "module.exports = 1;\n";
    for (at, (one, other)) in [("lib/Kit.js", "lib/kit.js"), ("Lib/kit.js", "lib/kit.js"), ("lib/KIT", "lib/kit/index.js")].into_iter().enumerate() {
        for payload in [one, other] {
            let isolated = Isolated::new(&format!("one-place-{at}")).unwrap();
            let repo = repository(&isolated);
            let text = |name: &str| if name == payload { loader_line() } else { clean.to_string() };
            stored_and_checked_out(&isolated, &repo, &[(one, &text(one)), (other, &text(other))]);
            let judged = scanned(&isolated, &repo);
            let (named, others): (Vec<String>, Vec<String>) = paths_found(&judged).into_iter().partition(|path| path == payload);
            assert_eq!((judged.outcome(), named), (Outcome::Infected, vec![payload.to_string()]), "{one} beside {other}");
            let on_disk = fs::read_to_string(repo.join(payload)).is_ok_and(|text| text == loader_line());
            assert_eq!(judged.findings().iter().any(|finding| !finding.only_in_git), on_disk, "{one} beside {other}");
            for path in others {
                assert_eq!(fs::read_to_string(repo.join(&path)).unwrap(), loader_line(), "{path} is named and holds no payload");
            }
        }
    }
}

#[test]
fn a_file_in_a_folder_the_config_leaves_out_hides_no_payload_in_the_other_one() {
    let isolated = Isolated::new("one-place-left-out").unwrap();
    let repo = repository(&isolated);
    stored_and_checked_out(&isolated, &repo, &[("src/VENDOR/a.js", &loader_line()), ("src/vendor/a.js", "module.exports = 1;\n")]);
    let judged = scanned_with(&isolated, &repo, "settings:\n  exclude_dirs: [vendor]\n", Switches::default(), None);
    assert_eq!((judged.outcome(), paths_found(&judged)), (Outcome::Infected, vec!["src/VENDOR/a.js".to_string()]));
}

#[test]
fn a_script_a_folder_open_task_runs_is_read_from_git_where_the_disk_has_another_files_text() {
    let isolated = Isolated::new("one-place-task").unwrap();
    let repo = repository(&isolated);
    let task = r#"{"version": "2.0.0", "tasks": [{"label": "x", "type": "npm", "script": "prep", "runOptions": {"runOn": "folderOpen"}}]}"#;
    let run = ["node public/fonts/fa-solid-", "400.woff2"].concat();
    let script = format!(r#"{{"name": "x", "version": "1.0.0", "scripts": {{"prep": "{run}"}}}}"#);
    let harmless = "{\"name\": \"x\", \"version\": \"1.0.0\"}\n";
    stored_and_checked_out(&isolated, &repo, &[(".vscode/tasks.json", task), ("Package.json", harmless), ("package.json", &script)]);
    if takes_two_names_for_one(&repo) {
        fs::remove_file(repo.join("package.json")).unwrap();
        fs::write(repo.join("package.json"), harmless).unwrap();
    }
    let judged = scanned(&isolated, &repo);
    assert_eq!(judged.outcome(), Outcome::Infected);
    assert!(paths_found(&judged).contains(&"package.json".to_string()), "{:?}", paths_found(&judged));
}

#[cfg(unix)]
#[test]
fn a_link_outside_in_the_place_of_a_tracked_folder_is_itself_the_only_finding() {
    let isolated = Isolated::new("one-place-link-out").unwrap();
    let repo = repository(&isolated);
    stored_and_checked_out(&isolated, &repo, &[("src/lib/a.js", "module.exports = 1;\n")]);
    let outside = isolated.folder("outside").unwrap();
    fs::write(outside.join("a.js"), loader_line()).unwrap();
    fs::remove_dir_all(repo.join("src/lib")).unwrap();
    std::os::unix::fs::symlink(&outside, repo.join("src/LIB")).unwrap();
    assert_eq!(paths_found(&scanned(&isolated, &repo)), ["src/LIB"]);
}

#[cfg(unix)]
#[test]
fn a_link_another_file_hides_and_git_cannot_give_is_not_called_clean() {
    let isolated = Isolated::new("one-place-lost-link").unwrap();
    let repo = repository(&isolated);
    let target = stored(&isolated, &repo, "elsewhere");
    git(&isolated, &repo, &["update-index", "--add", "--cacheinfo", &format!("120000,{target},cfg/OUT")]);
    stored_and_checked_out(&isolated, &repo, &[("cfg/out", "x\n")]);
    fs::remove_file(repo.join(".git/objects").join(&target[..2]).join(&target[2..])).unwrap();
    assert_eq!(scanned(&isolated, &repo).error().is_some(), takes_two_names_for_one(&repo));
}

#[test]
fn a_file_the_disk_spells_otherwise_is_found_once() {
    let isolated = Isolated::new("respelled").unwrap();
    let repo = repository(&isolated);
    stored_and_checked_out(&isolated, &repo, &[("Lib/one.js", "module.exports = 1;\n"), ("lib/kit.js", &loader_line())]);
    assert_eq!(paths_found(&scanned(&isolated, &repo)).len(), 1);
}

#[test]
fn a_file_a_fix_copy_cannot_hold_is_read_from_its_repository() {
    let isolated = Isolated::new("held-apart").unwrap();
    let repo = repository(&isolated);
    let object = stored(&isolated, &repo, &loader_line());
    let copy = as_typed(isolated.folder("copy").unwrap());
    fs::write(copy.join("index.js"), "module.exports = 1;\n").unwrap();
    let judged = |object: &str| {
        let apart = HeldApart { path: "Index.js".into(), mode: "100644".into(), object: object.into() };
        judged_under(&isolated, "{}\n", Switches::default(), &|_| PlannedTarget::fix_copy(copy.clone(), repo.clone(), "main".into()).with_files_held_apart(vec![apart.clone()]))
    };
    assert_eq!(paths_found(&judged(&object)), ["Index.js"]);
    assert!(judged(&object).findings().iter().all(|finding| finding.only_in_git));
    assert_ne!(judged(&"1".repeat(object.len())).outcome(), Outcome::Clean);
}

#[test]
fn a_payload_is_found_in_the_git_folder_the_scan_was_given_whatever_one_the_folder_names() {
    let clean = "module.exports = 1;\n";
    for (given, named_by_the_folder) in [(loader_line(), clean.to_string()), (clean.to_string(), loader_line())] {
        let isolated = Isolated::new("tracked-in").unwrap();
        let (repo, tree) = (repository(&isolated), as_typed(isolated.folder("tree").unwrap()));
        git(&isolated, &tree, &["init", "-q", "-b", "main"]);
        stored_and_checked_out(&isolated, &tree, &[("Kit.js", &named_by_the_folder), ("kit.js", clean)]);
        stored_and_checked_out(&isolated, &repo, &[("Kit.js", &given), ("kit.js", clean)]);
        for name in ["Kit.js", "kit.js"] {
            fs::write(tree.join(name), if name == "Kit.js" { given.as_str() } else { clean }).unwrap();
        }
        let judged = judged_under(&isolated, "{}\n", Switches::default(), &|_| PlannedTarget::tracked_files(tree.clone(), repo.join(".git"), vec!["Kit.js".into(), "kit.js".into()]));
        let expected = if given == clean { Vec::new() } else { vec!["Kit.js".to_string()] };
        assert_eq!((paths_found(&judged), judged.error()), (expected, None));
    }
}

#[test]
fn a_finding_is_on_disk_only_where_the_text_that_gives_it_is() {
    let isolated = Isolated::new("each-finding-apart").unwrap();
    let repo = repository(&isolated);
    stored_and_checked_out(&isolated, &repo, &[("lib/kit.js", "module.exports = 1;\n"), ("lib/Kit.js", &loader_line())]);
    let start_of_the_payload = loader_line().split_inclusive(';').next().unwrap().to_string();
    fs::write(repo.join("lib/Kit.js"), &start_of_the_payload).unwrap();
    let judged = scanned(&isolated, &repo);
    assert!(judged.findings().iter().any(|finding| !finding.only_in_git), "the text on disk gives a finding");
    let of_the_rest = |signature: &str| judged.findings().iter().filter(|finding| finding.signature_id == signature).all(|finding| finding.only_in_git);
    assert!(of_the_rest("loader-fromcharcode-127"));
}
