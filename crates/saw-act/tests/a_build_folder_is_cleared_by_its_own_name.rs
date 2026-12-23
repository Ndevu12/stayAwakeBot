//! A confirmed infection clears a build folder the disk lists by one of saw's names, and no folder spelled in other letters.

use std::fs;

use saw_act::remediation::installed::remove_confirmed;
use saw_platform::sandbox::Isolated;

#[test]
fn a_folder_spelled_in_other_letters_stays_with_the_work_in_it() {
    let isolated = Isolated::new("build-folder-name").unwrap();
    let root = isolated.folder("project").unwrap();
    for folder in ["Build", "OUT", "dist"] {
        fs::create_dir(root.join(folder)).unwrap();
        fs::write(root.join(folder).join("app.js"), "unsaved work\n").unwrap();
    }
    let report = remove_confirmed(&root, &[], true, None).unwrap();
    let mut left: Vec<String> = fs::read_dir(&root).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
    left.sort();
    assert_eq!((report.removed_builds, left), (vec!["dist".to_string()], vec!["Build".to_string(), "OUT".to_string()]));
    assert_eq!(fs::read_to_string(root.join("Build/app.js")).unwrap(), "unsaved work\n");
}
