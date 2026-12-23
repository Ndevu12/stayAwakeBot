//! Tests how a disk's own spelling of a path is told from the one asked for.

use std::fs;
use std::path::Path;

use saw_platform::files::SpelledOnDisk;
use saw_platform::sandbox::Isolated;

#[test]
fn a_path_is_spelled_as_its_folder_lists_it() {
    let isolated = Isolated::new("spelling").unwrap();
    isolated.file("Docs/Guide.md", b"text").unwrap();
    let root = isolated.root();
    let takes_two_names_for_one = fs::symlink_metadata(root.join("docs")).is_ok();
    let spelled = |path: &str| SpelledOnDisk::below(root).spelled(Path::new(path)).display().to_string().replace('\\', "/");
    assert_eq!(spelled("Docs/Guide.md"), "Docs/Guide.md");
    assert_eq!(spelled("Docs/missing.md"), "Docs");
    assert_eq!(spelled("Docs/Guide.md/below"), "Docs/Guide.md");
    assert_eq!(spelled("docs/guide.md"), if takes_two_names_for_one { "Docs/Guide.md" } else { "" });
    assert_eq!(spelled("Docs/GUIDE.md"), if takes_two_names_for_one { "Docs/Guide.md" } else { "Docs" });
}
