//! Planted OS services and launch agents, found in fixture folders for systemd and for macOS.

use std::path::PathBuf;

use saw_domains::host::models::ids_of;
use saw_domains::host::os_service::{check_persistence, ServiceFolders};
use saw_platform::sandbox::Isolated;

fn folders(isolated: &Isolated) -> ServiceFolders {
    ServiceFolders::of_this_host(&isolated.sandbox().env().home())
}

#[test]
fn the_folders_read_put_the_users_own_first() {
    let folders = ServiceFolders::of_this_host(&PathBuf::from("/h"));
    assert_eq!(folders.user_owned(), [PathBuf::from("/h/.config/systemd/user"), PathBuf::from("/h/Library/LaunchAgents")]);
    assert_eq!(folders.systemd_units[1], PathBuf::from("/etc/systemd/system"));
    assert_eq!(folders.launch_agents[2], PathBuf::from("/Library/LaunchDaemons"));
}

#[test]
fn the_wiper_unit_and_a_lookalike_are_named() {
    let isolated = Isolated::new("services-systemd").unwrap();
    let named = isolated.file("home/.config/systemd/user/gh-token-monitor.service", b"").unwrap();
    let lookalike = isolated.file("home/.config/systemd/user/Token-Monitor.timer", b"").unwrap();
    isolated.file("home/.config/systemd/user/gh-token.conf", b"").unwrap();
    let folders = ServiceFolders { systemd_units: vec![folders(&isolated).systemd_units[0].clone()], launch_agents: Vec::new() };
    let issues = check_persistence(&folders).unwrap();
    assert_eq!(ids_of(&issues), ["os-service-persistence"]);
    assert_eq!(
        issues[0].detail.with_surrogates_replaced(),
        format!(
            "Found a planted OS service / launch agent — the reported wiper service ({}); lookalike unit(s) to investigate ({}). It watches for credential rotation and wipes the home directory.",
            named.display(),
            lookalike.display()
        )
    );
    assert!(issues[0].remediation.with_surrogates_replaced().starts_with("Do NOT rotate any credential yet."));
    assert!(issues[0].command.as_ref().map(|text| text.with_surrogates_replaced()).as_deref().unwrap().starts_with("systemctl --user disable --now <unit>\n"));
}

#[test]
fn a_planted_macos_launch_agent_is_found_on_fixture_data() {
    let isolated = Isolated::new("services-launchd").unwrap();
    let agent = isolated.file("home/Library/LaunchAgents/com.gh-token-monitor.plist", b"").unwrap();
    isolated.file("home/Library/LaunchAgents/com.apple.plist", b"").unwrap();
    let folders = ServiceFolders { systemd_units: Vec::new(), launch_agents: vec![folders(&isolated).launch_agents[0].clone()] };
    let issues = check_persistence(&folders).unwrap();
    assert!(issues[0].detail.with_surrogates_replaced().contains(&format!("the reported wiper service ({})", agent.display())));
}

#[cfg(unix)]
#[test]
fn an_unreadable_user_folder_leaves_the_host_unknown_and_a_system_one_does_not() {
    use std::os::unix::fs::PermissionsExt;
    if saw_platform::account::effective_user_id() == 0 {
        return;
    }
    let isolated = Isolated::new("services-locked").unwrap();
    let user = isolated.folder("home/.config/systemd/user").unwrap();
    let system = isolated.folder("etc/systemd/system").unwrap();
    for folder in [&user, &system] {
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    let folders = ServiceFolders { systemd_units: vec![user.clone(), system.clone()], launch_agents: Vec::new() };
    let issues = check_persistence(&folders).unwrap();
    for folder in [&user, &system] {
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert_eq!(ids_of(&issues), ["persistence-surface-unverified"]);
    assert!(issues[0].detail.with_surrogates_replaced().contains(&user.display().to_string()));
    assert!(!issues[0].detail.with_surrogates_replaced().contains(&system.display().to_string()));
}

#[test]
fn absent_folders_are_clean() {
    let isolated = Isolated::new("services-none").unwrap();
    let home = folders(&isolated);
    let absent = ServiceFolders { systemd_units: home.systemd_units[..1].to_vec(), launch_agents: home.launch_agents[..1].to_vec() };
    assert!(check_persistence(&absent).unwrap().is_empty());
}
