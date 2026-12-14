//! A folder holding a known worm's staging kit is told from one that does not, and what saw
//! harden set aside is listed.

use saw_domains::host::staging_kit::{being_removed, held_aside, holds_a_kit, kits_from_text};
use saw_platform::sandbox::Isolated;

#[test]
fn a_kit_is_told_only_when_its_manifest_names_nothing_else() {
    let sandbox = Isolated::new("staging-kit").unwrap();
    sandbox.file("kit/package.json", br#"{"dependencies": {"axios": "1"}}"#).unwrap();
    sandbox.file("more/package.json", br#"{"dependencies": {"axios": "1", "left-pad": "1"}}"#).unwrap();
    sandbox.file("named/package.json", br#"{"dependencies": {"axios": "1"}, "name": "x"}"#).unwrap();
    sandbox.file("text/package.json", b"not json").unwrap();
    assert!(holds_a_kit(&sandbox.root().join("kit")).unwrap());
    for folder in ["more", "named", "text", "missing"] {
        assert!(!holds_a_kit(&sandbox.root().join(folder)).unwrap(), "{folder}");
    }
}

#[cfg(unix)]
#[test]
fn a_manifest_that_is_a_pipe_is_not_waited_on() {
    let sandbox = Isolated::new("staging-kit-pipe").unwrap();
    sandbox.pipe("kit/package.json").unwrap();
    assert!(!holds_a_kit(&sandbox.root().join("kit")).unwrap());
}

#[test]
fn malformed_kit_data_is_refused_with_main_s_wording() {
    assert_eq!(kits_from_text("kits: []").unwrap_err(), "the staging kits file names no kit");
    assert_eq!(
        kits_from_text("kits: [{manifest: a/b, only_keys: [x], packages: [y]}]").unwrap_err(),
        "a staging kit needs a manifest file name: {'manifest': 'a/b', 'only_keys': ['x'], 'packages': ['y']}"
    );
    assert_eq!(kits_from_text("kits: [{manifest: m, only_keys: [x]}]").unwrap_err(), "a staging kit needs a non-empty list of names in `packages`");
}

#[test]
fn what_harden_set_beside_a_location_is_listed_oldest_name_first() {
    let sandbox = Isolated::new("staging-kit-beside").unwrap();
    for name in ["loc.saw-held-2", "loc.saw-held-10", "loc.saw-removing-1", "loc"] {
        sandbox.file(&format!("place/{name}"), b"").unwrap();
    }
    let location = sandbox.root().join("place/loc");
    assert_eq!(held_aside(&location).unwrap(), [location.with_file_name("loc.saw-held-10"), location.with_file_name("loc.saw-held-2")]);
    assert_eq!(being_removed(&location).unwrap(), [location.with_file_name("loc.saw-removing-1")]);
    assert!(held_aside(&sandbox.root().join("nowhere/loc")).unwrap().is_empty());
}
