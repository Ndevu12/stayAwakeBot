//! Each system names a file the same way for every spelling of its path, and looks a program up by the
//! names it runs.

use std::path::Path;

use saw_platform::files::{identity, Follow};
use saw_platform::programs::on_path::file_names;
use saw_platform::sandbox::Isolated;

#[test]
fn every_name_for_a_file_reaches_one_identity() {
    let sandbox = Isolated::new("standin-platform-identity").unwrap();
    let here = sandbox.folder("identity").unwrap();
    std::fs::write(here.join("one"), "one").unwrap();
    std::fs::write(here.join("other"), "one").unwrap();
    std::fs::hard_link(here.join("one"), here.join("second-name")).unwrap();
    let id = |path: &Path| identity(path, Follow::Links);
    let one = id(&here.join("one")).unwrap();
    assert_eq!(id(&here.join(".").join("one")).unwrap(), one);
    assert_eq!(id(&here.join("second-name")).unwrap(), one);
    assert_ne!(id(&here.join("other")).unwrap(), one);
    assert_ne!(id(&here).unwrap(), one);
    assert!(id(&here.join("absent")).is_err());
}

#[test]
fn a_program_is_looked_for_by_the_names_this_system_runs() {
    let isolated = Isolated::new("standin-platform-names").unwrap();
    assert!(isolated.root().is_dir());
    assert_eq!(file_names("git", false, ".COM;.EXE"), ["git"]);
    assert_eq!(file_names("git", true, ".COM;.EXE"), ["git.COM", "git.EXE"]);
    assert_eq!(file_names("git.exe", true, ".COM;.EXE"), ["git.exe"]);
}
