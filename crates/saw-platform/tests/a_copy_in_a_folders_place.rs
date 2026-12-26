//! Tests that a path leads in a copy of a folder where it leads in the folder itself, and is read in the copy.

#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use saw_platform::files::{StandsIn, Way, put_link};
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::paths::real_path;

#[test]
fn a_path_leads_where_it_leads_from_the_folder() {
    let sandbox = Isolated::new("stands-in").unwrap();
    let above = real_path(sandbox.root());
    let folder = above.join("work/repo");
    fs::create_dir_all(&folder).unwrap();
    put_link(&folder, &above.join("alias")).unwrap();
    put_link(&above.join("scratch"), &above.join("led")).unwrap();
    for (copy, given) in [("scratch/copy", "scratch/copy"), ("scratch/linked", "led/linked"), ("work/repo/tmp/copy", "work/repo/tmp/copy")] {
        let (copy, given) = (above.join(copy), above.join(given));
        for made in [folder.join("lib"), folder.join(".git/hooks"), copy.join("lib/deep"), above.join("work/shared")] {
            fs::create_dir_all(made).unwrap();
        }
        fs::write(folder.join(".git/hooks/pre-push"), "x").unwrap();
        fs::write(copy.join("text"), "x").unwrap();
        let stands_in = StandsIn::new(&folder, &given, Arc::default());
        let leads = |target: &Path, from: &str| {
            put_link(target, &copy.join(from)).unwrap();
            let place = given.join(from);
            let (leads_to, way) = stands_in.followed(&place);
            (leads_to, stands_in.on_disk(&place), way)
        };
        for (target, from, expected, on_disk, way) in [
            (PathBuf::from("../shared/x"), "a", above.join("work/shared/x"), above.join("work/shared/x"), Way::Open),
            (PathBuf::from("../repo/lib"), "b", folder.join("lib"), copy.join("lib"), Way::Open),
            (folder.join("lib"), "lib/c", folder.join("lib"), copy.join("lib"), Way::Open),
            (above.join("alias/lib"), "d", folder.join("lib"), copy.join("lib"), Way::Open),
            (PathBuf::from("lib/deep"), "e", folder.join("lib/deep"), copy.join("lib/deep"), Way::Open),
            (PathBuf::from("e/../../x"), "f", folder.join("x"), copy.join("x"), Way::Open),
            (PathBuf::from("e/../../../x"), "g", above.join("work/x"), above.join("work/x"), Way::Open),
            (PathBuf::from(".git/hooks/pre-push"), "i", folder.join(".git/hooks/pre-push"), folder.join(".git/hooks/pre-push"), Way::Open),
            (PathBuf::from("g"), "g", folder.join("g"), copy.join("g"), Way::Loops),
            (PathBuf::from("none/../../shared"), "h", above.join("work/shared"), above.join("work/shared"), Way::OnceAFolderIsThere),
            (PathBuf::from("text/"), "k", folder.join("text"), copy.join(".git/nowhere"), Way::Broken),
            (PathBuf::from("lib/"), "l", folder.join("lib"), copy.join("lib"), Way::Open),
            (PathBuf::from("text/../../shared"), "j", above.join("work/shared"), copy.join(".git/nowhere"), Way::Broken),
        ] {
            assert_eq!(leads(&target, from), (expected, on_disk, way), "{from} -> {} in {}", target.display(), given.display());
        }
        put_link(Path::new("../../lib/deep/run.sh"), &folder.join(".git/hooks/pre-commit")).unwrap();
        assert_eq!(stands_in.on_disk(&folder.join(".git/hooks/pre-commit")), copy.join("lib/deep/run.sh"));
    }
}

#[test]
fn a_file_the_checkout_does_not_track_stays_where_the_copy_leaves_room() {
    let sandbox = Isolated::new("stands-in-untracked").unwrap();
    let above = real_path(sandbox.root());
    let (folder, copy) = (above.join("repo"), above.join("copy"));
    for (place, files) in [(&folder, &["tools/tracked", "tools/ignored", "both/ignored", "file/ignored", "led/x", "gone/deep/tracked"]), (&copy, &["tools/own", "both/own", "file", "led/y"])] as [(&PathBuf, &[&str]); 2] {
        for file in files {
            fs::create_dir_all(place.join(file).parent().unwrap()).unwrap();
            fs::write(place.join(file), "x").unwrap();
        }
    }
    put_link(Path::new("led"), &folder.join("way")).unwrap();
    fs::create_dir(copy.join("way")).unwrap();
    let stands_in = StandsIn::new(&folder, &copy, Arc::new(["tools/tracked", "gone/deep/tracked"].map(PathBuf::from).into_iter().collect()));
    for (path, read_at) in [
        ("tools/tracked", copy.join("tools/tracked")),
        ("tools/ignored", folder.join("tools/ignored")),
        ("tools/own", copy.join("tools/own")),
        ("both/ignored", folder.join("both/ignored")),
        ("file/ignored", copy.join("file/ignored")),
        ("way/x", copy.join("way/x")),
        ("gone", copy.join("gone")),
        ("tools", copy.join("tools")),
        ("none", copy.join("none")),
    ] {
        assert_eq!(stands_in.on_disk(&folder.join(path)), read_at, "{path}");
    }
    assert_eq!(stands_in.entries(&folder.join("tools")).unwrap(), [folder.join("tools/ignored"), folder.join("tools/own")]);
    assert_eq!(stands_in.entries(&folder.join("way")).unwrap(), Vec::<PathBuf>::new());
}

#[test]
fn a_copy_of_a_bare_repository_is_followed_like_a_checkout_beside_it() {
    let sandbox = Isolated::new("stands-in-bare").unwrap();
    let above = real_path(sandbox.root());
    let (bare, copy) = (above.join("repo.git"), above.join("scratch/copy"));
    for made in [bare.join("hooks"), bare.join("own"), copy.join("hooks"), copy.join("tools"), above.join("checkout-0")] {
        fs::create_dir_all(made).unwrap();
    }
    put_link(Path::new("../elsewhere"), &bare.join("modules")).unwrap();
    let stands_in = StandsIn::a_checkout_of(&bare, &copy).with_submodules(vec![PathBuf::from("vendor/lib")]);
    let checkout = above.join("checkout-1");
    for (target, expected, on_disk, way) in [
        ("../hooks/x", checkout.join("hooks/x"), copy.join("hooks/x"), Way::Open),
        ("../.git/hooks/x", checkout.join(".git/hooks/x"), bare.join("hooks/x"), Way::Open),
        ("../.git/modules/a/config", checkout.join(".git/modules/a/config"), bare.join("modules/a/config"), Way::Open),
        ("../.git/hooks/../../tools/x", checkout.join("tools/x"), copy.join("tools/x"), Way::Open),
        ("../vendor/lib/../../tools/x", checkout.join("tools/x"), copy.join("tools/x"), Way::Open),
        ("../own/x", checkout.join("own/x"), copy.join("own/x"), Way::Open),
        ("../../repo.git/hooks/x", bare.join("hooks/x"), bare.join("hooks/x"), Way::Open),
        ("../none/../tools/x", checkout.join("tools/x"), copy.join("tools/x"), Way::OnceAFolderIsThere),
    ] {
        put_link(Path::new(target), &copy.join("tools/link")).unwrap();
        let place = copy.join("tools/link");
        let (leads_to, found) = stands_in.followed(&place);
        assert_eq!((leads_to, stands_in.on_disk(&place), found), (expected, on_disk, way), "{target}");
    }
    assert_eq!(stands_in.checkout_of_a_bare_repository(), Some(checkout.as_path()));
}
