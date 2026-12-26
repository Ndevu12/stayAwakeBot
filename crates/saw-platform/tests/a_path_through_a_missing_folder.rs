//! Tests where a path leads that goes in and out of a folder that is not there.

#![cfg(unix)]

use std::fs;
use std::path::Path;

use saw_platform::files::{put_link, with_every_folder_there, with_its_folder_there};
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::paths::real_path;

#[test]
fn a_path_leads_where_it_leads_with_the_folder_there() {
    let sandbox = Isolated::new("missing-folder").unwrap();
    let root = real_path(sandbox.root());
    fs::create_dir_all(root.join("tools")).unwrap();
    fs::write(root.join("tools/t"), "x").unwrap();
    put_link(Path::new("loop"), &root.join("loop")).unwrap();
    for (target, expected) in [
        ("tools/t", "link"),
        ("none/../tools/t", "tools/t"),
        ("none/deep/../../tools", "tools"),
        ("none/../tools/none", "link"),
        ("none/t", "link"),
        ("tools/t/../t", "link"),
        ("none/../tools/t/../t", "link"),
        ("none/../tools/t/", "link"),
        ("none/../tools/t/.", "link"),
        ("none/../tools/.", "tools"),
        ("none/../tools/", "tools"),
        ("none/../loop/../tools/t", "link"),
        ("link", "link"),
    ] {
        put_link(Path::new(target), &root.join("link")).unwrap();
        assert_eq!(with_every_folder_there(&root.join("link")), root.join(expected), "{target}");
    }
    put_link(Path::new("none/../tools"), &root.join("folder")).unwrap();
    assert_eq!(with_every_folder_there(&root.join("folder/t")), root.join("tools/t"));
    put_link(Path::new("t"), &root.join("tools/again")).unwrap();
    assert_eq!(with_its_folder_there(&root.join("folder/again")), root.join("tools/again"));
    assert_eq!(with_its_folder_there(&root.join("tools/again")), root.join("tools/again"));
}
