//! The application-bundle check: a module with content appended after a long pad is found, a
//! content scan corroborates or fails to clear it, and what could not be read is named.

use std::path::{Path, PathBuf};

use saw_domains::host::app_bundle::check_app_bundles;
use saw_domains::host::app_bundle::marker_scan::FolderVerdict;
use saw_domains::host::app_bundle::roots::{app_bundle_js_roots, packed_archives, BundleBases, MAX_DATA_DIRECTORY_DEPTH};
use saw_domains::host::models::ids_of;
use saw_domains::host::outcome::CheckStopped;
use saw_platform::sandbox::Isolated;

fn appended() -> Vec<u8> {
    let mut bytes = b"module.exports = 1;\n".to_vec();
    bytes.extend(std::iter::repeat_n(b' ', 60));
    bytes.extend(std::iter::repeat_n(b'x', 50));
    bytes.push(b'\n');
    bytes
}

fn bundles_under(base: &Path) -> BundleBases {
    BundleBases { bundles: vec![base.to_path_buf()], ..BundleBases::default() }
}

#[test]
fn an_appended_module_is_info_and_a_clean_one_is_not_reported() {
    let isolated = Isolated::new("app-bundle-found").unwrap();
    let module = isolated.file("apps/Editor/resources/app/main.js", &appended()).unwrap();
    isolated.file("apps/Editor/resources/app/clean.js", &b"function f() { return 1; }\n".repeat(20)).unwrap();
    let issues = check_app_bundles(&bundles_under(&isolated.root().join("apps")), None);
    assert_eq!(ids_of(&issues), ["app-bundle-appended-module"]);
    assert_eq!(issues[0].severity, "info");
    assert_eq!(
        issues[0].detail.with_surrogates_replaced(),
        format!("{} carries content its build would not have produced. `saw audit --verify` looks harder at it.", module.display())
    );
}

#[test]
fn npm_own_client_is_read_whole_and_named_as_npm_once() {
    let isolated = Isolated::new("app-bundle-npm-client").unwrap();
    let client = isolated.root().join("prefix/lib/node_modules/npm");
    let module = isolated.file("prefix/lib/node_modules/npm/lib/cli.js", &appended()).unwrap();
    isolated.file("prefix/lib/node_modules/npm/lib/commands/install.js", &b"function f() { return 1; }\n".repeat(20)).unwrap();
    let bases = BundleBases { bundles: vec![isolated.root().join("prefix")], npm_clients: vec![client, isolated.root().join("absent/npm")], ..BundleBases::default() };
    let issues = check_app_bundles(&bases, None);
    assert_eq!(ids_of(&issues), ["app-bundle-appended-module"]);
    assert_eq!(issues[0].title.with_surrogates_replaced(), "npm's own client looks modified");
    assert_eq!(
        issues[0].detail.with_surrogates_replaced(),
        format!("{} carries content npm's release would not have produced. `saw audit --verify` looks harder at it.", module.display())
    );
    assert!(issues[0].remediation.with_surrogates_replaced().starts_with("Do not run npm"), "{}", issues[0].remediation.with_surrogates_replaced());
    let confirmed = |_: &Path| Ok(FolderVerdict { markers: vec!["marker".into()], ..FolderVerdict::default() });
    let issues = check_app_bundles(&bases, Some(&confirmed));
    assert_eq!((ids_of(&issues), issues[0].title.with_surrogates_replaced()), (vec!["app-bundle-payload"], "Worm markers inside npm's own client".to_string()));
}

#[test]
fn confirmed_markers_make_a_payload_and_a_failed_scan_is_not_a_clear() {
    let isolated = Isolated::new("app-bundle-verify").unwrap();
    isolated.file("apps/Editor/resources/app/main.js", &appended()).unwrap();
    let bases = bundles_under(&isolated.root().join("apps"));
    let confirmed = |_: &Path| Ok(FolderVerdict { markers: vec!["marker".into()], ..FolderVerdict::default() });
    let issues = check_app_bundles(&bases, Some(&confirmed));
    assert_eq!((ids_of(&issues), issues[0].severity.as_str()), (vec!["app-bundle-payload"], "warning"));
    let failed = |_: &Path| Err(CheckStopped { kind: "PermissionError".into(), message: "denied".into() });
    let issues = check_app_bundles(&bases, Some(&failed));
    assert_eq!(ids_of(&issues), ["app-bundle-appended-module", "app-bundle-scan-blocked"]);
    assert!(issues[1].detail.with_surrogates_replaced().contains("PermissionError: denied"), "{}", issues[1].detail.with_surrogates_replaced());
}

#[test]
fn a_long_clean_line_before_many_line_breaks_is_not_taken_for_a_padded_one() {
    let isolated = Isolated::new("app-bundle-long-line").unwrap();
    let mut clean = b"const text = 'head".to_vec();
    clean.extend([b' '; 5000]);
    clean.extend([b'x'; 50]);
    clean.extend(b"';");
    clean.extend([b'\n'; 15]);
    isolated.file("apps/Editor/resources/app/long.js", &clean).unwrap();
    let mut spaced = appended();
    spaced.extend([b'\n'; 15]);
    let module = isolated.file("apps/Editor/resources/app/spaced.js", &spaced).unwrap();
    let issues = check_app_bundles(&bundles_under(&isolated.root().join("apps")), None);
    assert_eq!(ids_of(&issues), ["app-bundle-appended-module"]);
    assert!(issues[0].detail.with_surrogates_replaced().starts_with(&module.display().to_string()));
}

#[cfg(unix)]
#[test]
fn an_application_folder_that_will_not_open_is_named_unreadable_and_a_closed_folder_above_one_is_not() {
    let isolated = Isolated::new("app-bundle-closed-on-the-way").unwrap();
    isolated.file("apps/Vendor/Editor/resources/app.asar", b"").unwrap();
    isolated.folder("apps/Vendor/Editor/resources/app").unwrap();
    isolated.file("apps/System/Private/resources/app.asar", b"").unwrap();
    let (closed, above) = (isolated.root().join("apps/Vendor/Editor/resources"), isolated.root().join("apps/System"));
    set_mode(&closed, 0o000);
    set_mode(&above, 0o000);
    let bases = bundles_under(&isolated.root().join("apps"));
    let (mut archives_blocked, mut trees_blocked) = (Vec::new(), Vec::new());
    let (archives, roots) = (packed_archives(&bases, &mut archives_blocked), app_bundle_js_roots(&bases, &mut trees_blocked));
    let issues = check_app_bundles(&bases, None);
    set_mode(&closed, 0o755);
    set_mode(&above, 0o755);
    if running_as_root() {
        return;
    }
    assert!(archives.is_empty() && roots.is_empty());
    assert_eq!((archives_blocked, trees_blocked), (vec![closed.clone()], vec![closed.clone()]));
    assert_eq!(ids_of(&issues), ["app-bundle-module-unreadable"]);
}

#[cfg(unix)]
#[test]
fn a_pipe_and_a_base_that_will_not_open_are_named_unreadable() {
    let isolated = Isolated::new("app-bundle-unreadable").unwrap();
    let pipe = isolated.pipe("apps/Editor/resources/app/pipe.js").unwrap();
    let shut = isolated.folder("shut").unwrap();
    set_mode(&shut, 0o000);
    let bases = BundleBases { bundles: vec![isolated.root().join("apps"), shut.clone()], ..BundleBases::default() };
    let issues = check_app_bundles(&bases, None);
    set_mode(&shut, 0o755);
    assert_eq!(ids_of(&issues), ["app-bundle-module-unreadable"]);
    if running_as_root() {
        return;
    }
    assert!(issues[0].detail.with_surrogates_replaced().contains(&format!("2 of them — {}; {}.", shut.display(), pipe.display())), "{}", issues[0].detail.with_surrogates_replaced());
}

#[cfg(unix)]
#[test]
fn a_closed_data_folder_that_held_no_module_is_partly_examined_not_unreadable() {
    if running_as_root() {
        return;
    }
    let isolated = Isolated::new("app-bundle-data").unwrap();
    let closed = isolated.folder("data/Settings/closed").unwrap();
    set_mode(&closed, 0o000);
    let bases = BundleBases { data: vec![isolated.root().join("data")], ..BundleBases::default() };
    let issues = check_app_bundles(&bases, None);
    set_mode(&closed, 0o755);
    assert_eq!(ids_of(&issues), ["app-bundle-partly-examined"]);
}

#[cfg(unix)]
#[test]
fn a_linked_or_nested_bundle_is_read_once_and_a_data_folder_to_a_depth() {
    let isolated = Isolated::new("app-bundle-roots").unwrap();
    let apps = isolated.folder("apps").unwrap();
    isolated.folder("apps/Real/resources/app/inner/resources/app").unwrap();
    std::os::unix::fs::symlink(apps.join("Real"), apps.join("Alias")).unwrap();
    isolated.folder("data/Editor").unwrap();
    let bases = BundleBases { data: vec![isolated.root().join("data")], ..bundles_under(&apps) };
    let mut unlistable = Vec::new();
    let roots = app_bundle_js_roots(&bases, &mut unlistable);
    let found: Vec<(PathBuf, Option<usize>, bool)> = roots.into_iter().map(|root| (root.path, root.max_depth, root.is_a_bundle)).collect();
    assert_eq!(
        found,
        [
            (apps.join("Alias/resources/app"), None, true),
            (isolated.root().join("data/Editor"), Some(MAX_DATA_DIRECTORY_DEPTH), false),
        ]
    );
    assert!(unlistable.is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn this_linux_host_reads_its_configuration_folder_as_data_and_skips_macos_and_windows_folders() {
    let isolated = Isolated::new("app-bundle-bases").unwrap();
    let env = isolated.sandbox().env();
    let bases = BundleBases::of_this_host(env);
    assert_eq!(bases.data, [env.xdg_config_home()]);
    assert!(bases.bundles.contains(&PathBuf::from("/opt")) && bases.bundles.contains(&env.home().join("opt")));
    assert_eq!(bases.packaged.len(), 5);
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(unix)]
fn running_as_root() -> bool {
    saw_platform::account::effective_user_id() == 0
}
