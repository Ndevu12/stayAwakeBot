//! The self-hosted runner check: install folders, service listings, and the question that proves
//! the listings are read in the right column.

use saw_domains::host::models::{ids_of, WIPER_NOTE};
use saw_domains::host::runner::{
    check_runner_persistence, label_shaped, runner_dir_candidates, runner_services, services_predicate, user_runner_dirs,
};
use saw_platform::sandbox::Isolated;

const SYSTEMCTL_ROW: &str = "actions.runner.acme-repo.box.service loaded active running GitHub Actions Runner\n";

fn no_listings(_: &[String]) -> Option<String> {
    None
}

fn systemctl_only(argv: &[String]) -> Option<String> {
    (argv[0] == "systemctl").then(|| SYSTEMCTL_ROW.to_string())
}

#[test]
fn the_candidates_put_the_home_folders_first_and_only_those_count_as_the_users() {
    let isolated = Isolated::new("runner-candidates").unwrap();
    let home = isolated.sandbox().env().home();
    let candidates = runner_dir_candidates(&home);
    assert_eq!(&candidates[..2], &[home.join("actions-runner"), home.join("runner")]);
    assert_eq!(candidates.len(), 4);
    assert_eq!(user_runner_dirs(&home), candidates[..2].to_vec());
}

#[test]
fn a_clean_home_with_no_service_manager_reports_nothing() {
    let isolated = Isolated::new("runner-clean").unwrap();
    let home = isolated.sandbox().env().home();
    assert!(check_runner_persistence(&user_runner_dirs(&home), &no_listings).is_empty());
    assert_eq!(services_predicate(&no_listings), None);
}

#[test]
fn an_installed_runner_and_a_registered_service_are_one_finding() {
    let isolated = Isolated::new("runner-found").unwrap();
    let home = isolated.sandbox().env().home();
    isolated.file("home/runner/.runner", b"{}").unwrap();
    let issues = check_runner_persistence(&user_runner_dirs(&home), &systemctl_only);
    assert_eq!(ids_of(&issues), ["self-hosted-runner-persistence"]);
    let detail = issues[0].detail.as_str().unwrap();
    assert!(detail.contains(&format!("install at {} (.runner config present)", home.join("runner").display())));
    assert!(detail.ends_with("registered service(s): actions.runner.acme-repo.box.service. If you did not set this up, it runs attacker workflows and survives credential rotation."));
    assert!(issues[0].remediation.as_str().unwrap().starts_with("Do NOT rotate credentials first.") && issues[0].remediation.as_str().unwrap().contains(WIPER_NOTE));
}

#[cfg(unix)]
#[test]
fn a_config_that_cannot_be_read_leaves_the_host_unknown() {
    let isolated = Isolated::new("runner-unread").unwrap();
    let home = isolated.sandbox().env().home();
    isolated.pipe("home/actions-runner/.runner").unwrap();
    isolated.file("home/runner", b"not a folder").unwrap();
    let issues = check_runner_persistence(&user_runner_dirs(&home), &no_listings);
    assert_eq!(ids_of(&issues), ["persistence-surface-unverified"]);
    let both = format!("{}; {}", home.join("actions-runner/.runner").display(), home.join("runner/.runner").display());
    assert!(issues[0].detail.as_str().unwrap().contains(&both));
}

#[test]
fn service_labels_are_found_once_in_every_listing_and_sorted_in_the_finding() {
    let launchctl = "PID\tStatus\tLabel\n-\t0\tactions.runner.b\n12\t0\tcom.apple.x\n";
    let read = |argv: &[String]| match argv[0].as_str() {
        "launchctl" => Some(launchctl.to_string()),
        _ => Some("actions.runner.a loaded\nactions.runner.b loaded\n".to_string()),
    };
    assert_eq!(runner_services(&read), ["actions.runner.b", "actions.runner.a"]);
    let issues = check_runner_persistence(&[], &read);
    assert!(issues[0].detail.as_str().unwrap().contains("registered service(s): actions.runner.a, actions.runner.b."));
}

#[test]
fn a_label_has_a_dotted_alphabetic_part_and_is_not_a_path() {
    for shaped in ["com.apple.x", "actions.runner.my-repo.svc", "dbus-org.\u{4e00}"] {
        assert!(label_shaped(shaped), "{shaped}");
    }
    for unshaped in ["0", ".x", "x.", "/usr/bin/a.b", "a=b.c", "1.2", "a-b.c-d", "\u{00b2}.\u{0663}"] {
        assert!(!label_shaped(unshaped), "{unshaped}");
    }
}

#[test]
fn a_listing_read_in_the_wrong_column_blocks_the_check() {
    let read = |argv: &[String]| (argv[0] == "launchctl").then(|| "PID Status Label\n1 0 0\n2 0 com.apple.x\n".to_string());
    let reason = services_predicate(&read).unwrap();
    assert!(reason.starts_with("This host's `launchctl` output is not in a form this check can read"));
    let empty = |_: &[String]| Some(String::new());
    assert!(services_predicate(&empty).unwrap().starts_with("The service managers on this host answered with nothing to read"));
    let idle_user = |argv: &[String]| Some(if argv[1] == "--user" { String::new() } else { SYSTEMCTL_ROW.to_string() });
    assert_eq!(services_predicate(&idle_user), None);
}

#[cfg(unix)]
#[test]
fn a_path_that_is_not_utf8_keeps_each_such_byte_as_a_lone_surrogate() {
    use std::os::unix::ffi::OsStringExt;
    let isolated = Isolated::new("runner-not-utf8").unwrap();
    let home = isolated.root().join(std::ffi::OsString::from_vec(b"r\xffnner".to_vec()));
    if std::fs::create_dir_all(home.join("runner")).is_err() {
        return;
    }
    std::fs::write(home.join("runner/.runner"), b"{}").unwrap();
    let issues = check_runner_persistence(&user_runner_dirs(&home), &no_listings);
    assert_eq!(issues[0].detail.as_str(), None);
    assert!(issues[0].detail.code_points().contains(&0xdcff));
}
