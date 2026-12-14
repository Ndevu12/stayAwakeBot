//! Property lists converted to XML through `plutil`, a program that fails or is missing reported as
//! a failure.

use saw_platform::programs::plist::{plist_as_xml_with, PlistNotConverted};
use saw_platform::sandbox::Isolated;

#[test]
fn a_missing_plutil_is_a_failure() {
    let isolated = Isolated::new("plist-missing").unwrap();
    let file = isolated.file("agent.plist", b"<plist/>").unwrap();
    let missing = isolated.root().join("no-plutil");
    assert!(matches!(plist_as_xml_with(&missing, &file), Err(PlistNotConverted::NotRun(_))));
}

#[cfg(unix)]
fn stand_in(isolated: &Isolated, script: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let program = isolated.file("bin/plutil", script.as_bytes()).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    program
}

#[cfg(unix)]
#[test]
fn the_xml_plutil_prints_is_returned_and_a_refusal_is_a_failure() {
    let isolated = Isolated::new("plist-stand-in").unwrap();
    let file = isolated.file("agent.plist", b"bplist00").unwrap();
    let printing = stand_in(&isolated, "#!/bin/sh\n[ \"$1 $2 $3 $4\" = '-convert xml1 -o -' ] || exit 3\nprintf '<plist>%s</plist>' \"$5\"\n");
    assert_eq!(plist_as_xml_with(&printing, &file).unwrap(), format!("<plist>{}</plist>", file.display()));
    let refusing = stand_in(&isolated, "#!/bin/sh\necho 'bad file' >&2\nexit 1\n");
    match plist_as_xml_with(&refusing, &file) {
        Err(PlistNotConverted::Refused { code, message }) => assert_eq!((code, message.as_str()), (Some(1), "bad file")),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[cfg(target_os = "macos")]
#[test]
fn the_system_plutil_converts_a_property_list() {
    let isolated = Isolated::new("plist-system").unwrap();
    let file = isolated.file("agent.plist", b"<?xml version=\"1.0\"?><plist version=\"1.0\"><string>x</string></plist>").unwrap();
    assert!(saw_platform::programs::plist::plist_as_xml(&file).unwrap().contains("<string>x</string>"));
}
