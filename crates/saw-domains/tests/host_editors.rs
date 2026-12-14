//! Editors are found by the layout on disk, named by their folder, and their profiles listed.

use saw_domains::host::editors::installed;
use saw_platform::sandbox::Isolated;

fn editor(sandbox: &Isolated, folder: &str) {
    sandbox.file(&format!("{folder}/User/settings.json"), b"{}").unwrap();
    sandbox.file(&format!("{folder}/User/globalStorage/state.vscdb"), b"").unwrap();
    sandbox.folder(&format!("{folder}/User/workspaceStorage")).unwrap();
}

#[test]
fn an_editor_and_its_profiles_are_found_and_named() {
    let sandbox = Isolated::new("editors-found").unwrap();
    editor(&sandbox, "base/Code");
    editor(&sandbox, "base/MyFork");
    sandbox.file("base/Code/User/profiles/work/settings.json", b"{}").unwrap();
    sandbox.file("base/Code/User/profiles/work/profile.json", br#"{"name": " Work "}"#).unwrap();
    sandbox.file("base/Bare/User/settings.json", b"{}").unwrap();
    sandbox.folder("base/zed").unwrap();
    let found = installed(Some(&[sandbox.root().join("base"), sandbox.root().join("missing")]), sandbox.sandbox().env());
    let names: Vec<&str> = found.editors.iter().map(|editor| editor.name.as_str()).collect();
    assert_eq!(names, ["MyFork", "VS Code", "VS Code (Work)"]);
    assert_eq!(found.not_modelled, ["Zed"]);
    assert!(found.unreadable.is_empty());
}

#[cfg(unix)]
#[test]
fn settings_reached_through_a_link_out_of_the_editor_cannot_be_read() {
    let sandbox = Isolated::new("editors-linked").unwrap();
    editor(&sandbox, "base/Code");
    let settings = sandbox.root().join("base/Code/User/settings.json");
    std::fs::remove_file(&settings).unwrap();
    std::os::unix::fs::symlink(sandbox.file("outside.json", b"{}").unwrap(), &settings).unwrap();
    let found = installed(Some(&[sandbox.root().join("base")]), sandbox.sandbox().env());
    assert!(found.editors.is_empty());
    assert_eq!(found.unreadable, [sandbox.root().join("base/Code")]);
}

#[test]
fn this_systems_own_folders_are_searched_when_none_are_given() {
    let sandbox = Isolated::new("editors-own").unwrap();
    editor(&sandbox, "home/.config/Cursor");
    let found = installed(None, sandbox.sandbox().env());
    if cfg!(target_os = "linux") {
        assert_eq!(found.editors.iter().map(|editor| editor.name.as_str()).collect::<Vec<_>>(), ["Cursor"]);
    }
}
