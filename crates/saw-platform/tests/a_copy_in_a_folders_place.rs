//! Tests that a path leads in a copy of a folder where it leads in the folder itself, and is read in the copy.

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
    let folder = above.join("work/repo");
    fs::create_dir_all(&folder).unwrap();
    put_link(&folder, &above.join("alias")).unwrap();
    put_link(&above.join("scratch"), &above.join("led")).unwrap();
    for (copy, given) in [("scratch/copy", "scratch/copy"), ("scratch/linked", "led/linked"), ("work/repo/tmp/copy", "work/repo/tmp/copy")] {
        let (copy, given) = (above.join(copy), above.join(given));
        for made in [folder.join("lib"), folder.join(".git/hooks"), copy.join("lib/deep"), above.join("work/shared")] {
            fs::create_dir_all(made).unwrap();
        }
        let stands_in = StandsIn::new(&folder, &given, &[folder.join(".git")]);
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
            (PathBuf::from("none/../../shared"), "h", above.join("work/shared"), above.join("work/shared"), Way::Broken),
        ] {
            assert_eq!(leads(&target, from), (expected, on_disk, way), "{from} -> {} in {}", target.display(), given.display());
        }
        put_link(Path::new("../../lib/deep/run.sh"), &folder.join(".git/hooks/pre-commit")).unwrap();
        assert_eq!(stands_in.on_disk(&folder.join(".git/hooks/pre-commit")), copy.join("lib/deep/run.sh"));
    }
}
