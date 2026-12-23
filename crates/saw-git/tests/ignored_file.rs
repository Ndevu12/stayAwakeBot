//! A new file is ignored by the ignore files of the folder it goes into and by the operator's own.

use std::fs;
use std::path::Path;

use saw_git::working_tree::ignored_file::is_ignored;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

#[test]
fn a_new_file_is_ignored_by_the_folders_rules_and_the_operators() {
    let isolated = Isolated::new("ignored-file").unwrap();
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let folder = isolated.sandbox().scratch().new_dir("a copy", None).unwrap();
    fs::create_dir_all(folder.join("ci")).unwrap();
    fs::write(folder.join("ci/gate.yml"), "name: gate\n").unwrap();
    let gate = Path::new("ci/gate.yml");
    assert_eq!(is_ignored(&git, &folder, gate), Some(false));
    for (rules, ignored) in [("ci/\n", true), ("*.yml\n!gate.yml\n", false), ("*.yml\n", true)] {
        fs::write(folder.join(".gitignore"), rules).unwrap();
        assert_eq!(is_ignored(&git, &folder, gate), Some(ignored), "{rules}");
    }
    fs::remove_file(folder.join(".gitignore")).unwrap();
    fs::write(isolated.folder("home/.config/git").unwrap().join("ignore"), "*.yml\n").unwrap();
    assert_eq!(is_ignored(&git, &folder, gate), Some(true));
}
