//! Whether a place a denial goes stays where it was named, and whether it can be made there
//! without the administrator.

#![cfg(unix)]

use std::os::unix::fs::{PermissionsExt, symlink};

use saw_platform::files::trusted_ancestor;
use saw_platform::host_denial::{can_write_into, lock_needs_privilege, privileged};
use saw_platform::sandbox::Isolated;

#[test]
fn a_folder_is_a_trusted_ancestor_and_a_link_this_account_made_is_not() {
    let isolated = Isolated::new("denial-places-ancestor").expect("sandbox");
    let folder = isolated.folder("real").expect("folder");
    let file = isolated.file("file", b"x").expect("file");
    let link = isolated.root().join("link");
    symlink(&folder, &link).expect("link");
    assert!(trusted_ancestor(&folder));
    assert!(!trusted_ancestor(&file));
    assert!(!trusted_ancestor(&isolated.root().join("missing")));
    assert_eq!(trusted_ancestor(&link), saw_platform::account::effective_user_id() == 0);
}

#[test]
fn a_denial_can_be_made_where_the_nearest_existing_folder_takes_writes() {
    let isolated = Isolated::new("denial-places-write").expect("sandbox");
    let open = isolated.folder("open").expect("folder");
    let closed = isolated.folder("closed").expect("folder");
    let file = isolated.file("file", b"x").expect("file");
    std::fs::set_permissions(&closed, PermissionsExt::from_mode(0o555)).expect("mode");
    let as_root = privileged();
    assert!(can_write_into(&open.join("a/b/c")));
    assert_eq!(can_write_into(&closed.join("a")), as_root);
    assert!(!can_write_into(&file.join("a")));
    std::fs::set_permissions(&closed, PermissionsExt::from_mode(0o755)).expect("mode");
}

#[test]
fn only_linux_needs_the_administrator_to_lock() {
    assert_eq!(lock_needs_privilege(), cfg!(target_os = "linux"));
    assert_eq!(privileged(), saw_platform::account::effective_user_id() == 0);
}
