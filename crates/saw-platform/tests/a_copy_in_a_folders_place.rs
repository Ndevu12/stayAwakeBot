//! Tests that a path leads in a copy of a folder where it leads in the folder itself.

#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::files::{StandsIn, Way, put_link};
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::paths::real_path;

#[test]
fn a_path_leads_where_it_leads_from_the_folder() {
    let sandbox = Isolated::new("stands-in").unwrap();
    let above = real_path(sandbox.root());
    let (folder, copy) = (above.join("work/repo"), above.join("scratch/copy"));
    for made in [folder.join("lib"), copy.join("lib/deep"), above.join("work/shared")] {
        fs::create_dir_all(made).unwrap();
    }
    put_link(&folder, &above.join("alias")).unwrap();
    let stands_in = StandsIn::new(&folder, &copy);
    let leads = |target: &Path, from: &str| {
        let place = copy.join(from);
        put_link(target, &place).unwrap();
        stands_in.followed(&place)
    };
    for (target, from, expected, way) in [
        (PathBuf::from("../shared/x"), "a", above.join("work/shared/x"), Way::Open),
        (PathBuf::from("../repo/lib"), "b", copy.join("lib"), Way::Open),
        (folder.join("lib"), "lib/c", copy.join("lib"), Way::Open),
        (above.join("alias/lib"), "d", copy.join("lib"), Way::Open),
        (PathBuf::from("lib/deep"), "e", copy.join("lib/deep"), Way::Open),
        (PathBuf::from("e/../../x"), "f", copy.join("x"), Way::Open),
        (PathBuf::from("e/../../../x"), "g", above.join("work/x"), Way::Open),
        (PathBuf::from("g"), "g", copy.join("g"), Way::Loops),
        (PathBuf::from("none/../../shared"), "h", above.join("work/shared"), Way::Broken),
    ] {
        assert_eq!(leads(&target, from), (expected, way), "{from} -> {}", target.display());
    }
    assert_eq!(stands_in.place_written(&copy.join(".git/../.gitcfg")), copy.join(".gitcfg"));
    assert_eq!(stands_in.place_written(&copy.join("../hooks")), above.join("work/hooks"));
    assert_eq!(stands_in.place_written(&above.join("alias/.husky")), copy.join(".husky"));
}
