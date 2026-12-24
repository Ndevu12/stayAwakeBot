//! A confirmed infection's installed trees, builds and lockfiles go, and what the operator keeps stays.

use std::fs;

use saw_act::remediation::installed::{
    derived_paths, kept_paths, lockfile_stays, remove_confirmed, unmatched_keep,
};
use saw_platform::env::Environment;
use saw_platform::files::path_text;
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::paths::real_path_or_as_written;
use saw_utils::encodings::surrogate_text::SurrogateText;

fn keep(given: &[&str]) -> Vec<SurrogateText> {
    given.iter().map(|entry| SurrogateText::from(*entry)).collect()
}

#[test]
fn installed_trees_builds_and_lockfiles_go() {
    let sandbox = Isolated::new("installed-remove").unwrap();
    let root = sandbox.folder("repo").unwrap();
    for file in [
        "node_modules/evil/index.js",
        "pkg/node_modules/x/i.js",
        ".pnp.cjs",
        "dist/app.js",
        "package-lock.json",
        "src/app.js",
    ] {
        sandbox.file(&format!("repo/{file}"), b"{}").unwrap();
    }
    let mut unreadable = Vec::new();
    assert_eq!(derived_paths(&root, &mut unreadable, &[]).len(), 3);
    let report = remove_confirmed(&root, &[], true, &[]).unwrap();
    assert_eq!(
        (
            report.removed_trees,
            report.removed_builds.as_slice(),
            report.removed_lockfiles.len()
        ),
        (3, ["dist".to_string()].as_slice(), 1)
    );
    assert!(
        report.acted()
            && report
                .note()
                .as_replaced_str()
                .starts_with("removed 3 installed tree(s); removed the lockfile; removed dist")
    );
    assert!(
        root.join("src/app.js").exists()
            && !root.join("node_modules").exists()
            && !root.join("package-lock.json").exists()
    );
}

#[test]
fn a_kept_folder_inside_a_tree_stays_and_is_named() {
    let sandbox = Isolated::new("installed-keep").unwrap();
    let root = sandbox.folder("repo").unwrap();
    sandbox
        .file("repo/node_modules/keep-me/k.js", b"k")
        .unwrap();
    sandbox.file("repo/node_modules/evil/e.js", b"e").unwrap();
    let kept = keep(&["./node_modules/keep-me/", "nothere", "../out"]);
    assert_eq!(
        kept_paths(&root, &kept),
        [root.join("node_modules/keep-me"), root.join("nothere")]
    );
    assert_eq!(unmatched_keep(&root, &kept), keep(&["nothere", "../out"]));
    let report = remove_confirmed(&root, &kept, false, &[]).unwrap();
    assert_eq!(report.operator_kept, keep(&["node_modules/keep-me"]));
    assert!(
        root.join("node_modules/keep-me/k.js").exists() && !root.join("node_modules/evil").exists()
    );
    assert!(
        report
            .note()
            .as_replaced_str()
            .contains("left in place as you asked: node_modules/keep-me")
    );
    assert!(fs::read_dir(root.join("node_modules")).unwrap().count() == 1);
}

#[test]
fn a_lockfile_in_other_capitals_goes_under_its_own_name() {
    let sandbox = Isolated::new("installed-lockfile-capitals").unwrap();
    let root = sandbox.folder("repo").unwrap();
    for file in ["node_modules/evil/index.js", "Package-Lock.json", "src/app.js"] {
        sandbox.file(&format!("repo/{file}"), b"{}").unwrap();
    }
    let report = remove_confirmed(&root, &[], true, &[]).unwrap();
    assert_eq!(report.removed_lockfiles.len(), 1);
    assert!(!root.join("Package-Lock.json").exists() && root.join("src/app.js").exists());
}

#[test]
fn the_lockfile_stays_on_a_runner() {
    let sandbox = Isolated::new("installed-runner").unwrap();
    assert!(!lockfile_stays(sandbox.sandbox().env()));
    let on_a_runner =
        Environment::from_variables([("GITHUB_ACTIONS".to_string(), "true".to_string())].into());
    assert!(lockfile_stays(&on_a_runner));
}

#[cfg(unix)]
#[test]
fn nothing_is_cleared_through_a_link_and_what_stays_there_is_named() {
    let sandbox = Isolated::new("installed-linked-tool-folder").unwrap();
    let root = sandbox.folder("repo").unwrap();
    for file in ["node_modules/evil/index.js", ".git/refs/heads/cache", "server/node_modules/x/i.js", "server/lib/cache/new.py"] {
        sandbox.file(&format!("repo/{file}"), b"mine").unwrap();
    }
    std::os::unix::fs::symlink(".git/refs/heads", root.join(".yarn")).unwrap();
    std::os::unix::fs::symlink("cache/new.py", root.join("server/lib/unplugged")).unwrap();
    std::os::unix::fs::symlink("lib", root.join("server/.yarn")).unwrap();
    let report = remove_confirmed(&root, &[], false, &[]).unwrap();
    assert!(root.join(".git/refs/heads/cache").exists() && root.join("server/lib/cache/new.py").exists());
    assert!(root.join("server/lib/unplugged").is_symlink());
    assert!(!root.join("node_modules").exists() && !root.join("server/node_modules").exists());
    let left: Vec<SurrogateText> = keep(&["server/.yarn/cache", "server/.yarn/unplugged", ".yarn/cache"]);
    assert_eq!((report.removed_trees, &report.not_removed, &report.behind_a_link), (2, &Vec::new(), &left));
    assert!(report.note().with_surrogates_replaced().ends_with("left for you to check, because it is reached through a link: .yarn/cache, server/.yarn/cache, server/.yarn/unplugged"));
}

#[cfg(unix)]
#[test]
fn a_cache_behind_a_link_that_goes_with_a_build_folder_is_not_named() {
    let sandbox = Isolated::new("installed-tool-folder-in-a-build").unwrap();
    let root = sandbox.folder("repo").unwrap();
    sandbox.file("repo/build/yarn/cache/x.zip", b"{}").unwrap();
    std::os::unix::fs::symlink("build/yarn", root.join(".yarn")).unwrap();
    let report = remove_confirmed(&root, &[], false, &[]).unwrap();
    assert!(!root.join("build").exists());
    assert_eq!((report.removed_builds, report.not_removed, report.behind_a_link), (vec!["build".to_string()], Vec::new(), Vec::new()));
}

#[cfg(unix)]
#[test]
fn a_cache_behind_a_link_that_a_run_removes_is_named_where_it_lies() {
    for (link, target, tool, holder) in [
        ("build", "real", "build/y", "repo/real/y"),
        ("dist", "../out", "dist/y", "out/y"),
        ("build/hold", "../../out/y", "build/hold", "out/y"),
        ("app/node_modules", "../../out", "app/node_modules/y", "out/y"),
    ] {
        let sandbox = Isolated::new("installed-tool-folder-behind-a-removed-link").unwrap();
        let root = sandbox.folder("repo").unwrap();
        let cache = sandbox.file(&format!("{holder}/cache/x.zip"), b"{}").unwrap();
        std::fs::create_dir_all(root.join(link).parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, root.join(link)).unwrap();
        std::os::unix::fs::symlink(tool, root.join(".yarn")).unwrap();
        let report = remove_confirmed(&root, &[], false, &[]).unwrap();
        assert!(cache.exists() && !root.join(link).is_symlink(), "{link}");
        let whole = path_text(&real_path_or_as_written(cache.parent().unwrap()));
        let named = if holder.starts_with("repo/") { SurrogateText::from("real/y/cache") } else { whole };
        assert_eq!((report.not_removed, report.behind_a_link), (Vec::new(), vec![named]), "{link}");
    }
}

#[cfg(unix)]
#[test]
fn a_kept_folder_behind_a_link_is_not_named_as_left() {
    for (tool, kept, named) in [
        ("lib/y", "lib/y/cache/mine", None),
        ("lib/y", "lib/y", None),
        ("build/y", "lib/y/cache", None),
        ("lib/y", "lib/y/cache/other", Some(".yarn/cache")),
        ("build/y", "lib/y/cache/other", Some("lib/y/cache")),
    ] {
        let sandbox = Isolated::new("installed-kept-behind-a-link").unwrap();
        let root = sandbox.folder("repo").unwrap();
        let mine = sandbox.file("repo/lib/y/cache/mine/x.zip", b"{}").unwrap();
        if kept.ends_with("other") {
            sandbox.file("repo/lib/y/cache/other/x.zip", b"{}").unwrap();
        }
        std::os::unix::fs::symlink("lib", root.join("build")).unwrap();
        std::os::unix::fs::symlink(tool, root.join(".yarn")).unwrap();
        std::fs::create_dir_all(root.join("app/node_modules")).unwrap();
        std::os::unix::fs::symlink(format!("../{tool}"), root.join("app/.yarn")).unwrap();
        let report = remove_confirmed(&root, &keep(&[kept]), false, &[]).unwrap();
        assert!(mine.exists() && !root.join("app/node_modules").exists(), "{tool} {kept}");
        let names: Vec<SurrogateText> = report.behind_a_link.iter().filter(|name| !name.with_surrogates_replaced().starts_with("app/")).cloned().collect();
        assert_eq!(names, named.map(SurrogateText::from).into_iter().collect::<Vec<_>>(), "{tool} {kept}");
    }
}

#[cfg(unix)]
#[test]
fn a_cache_reached_through_a_link_goes_once_from_its_own_place() {
    let sandbox = Isolated::new("installed-shared-tool-folder").unwrap();
    let root = sandbox.folder("repo").unwrap();
    for file in ["app/node_modules/x/i.js", ".yarn/cache/x.zip"] {
        sandbox.file(&format!("repo/{file}"), b"{}").unwrap();
    }
    std::os::unix::fs::symlink("../.yarn", root.join("app/.yarn")).unwrap();
    let report = remove_confirmed(&root, &[], false, &[]).unwrap();
    assert!(!root.join(".yarn/cache").exists());
    assert_eq!((report.removed_trees, report.not_removed, report.behind_a_link), (2, Vec::new(), Vec::new()));
}
