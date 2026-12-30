//! The host artifacts check grades what a worm wave stages in a prepared home folder: a lone weak
//! indicator informs, several together or a specific indicator warns, a scan may only raise the
//! grade, and an unreadable place is reported.

use std::io;
use std::path::{MAIN_SEPARATOR_STR, Path, PathBuf};

use saw_domains::host::models::HygieneIssue;
use saw_domains::host::host_artifacts::{ArtifactJudges, FolderScan, HostFacts, check_host_artifacts, global_folders, host_drop_files_outcome};
use saw_domains::host::outcome::CheckState;
use saw_platform::env::Environment;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_platform::sandbox::Isolated;

/// Answers a test sets: the controlled locations, the kit folders and one scan verdict for all.
#[derive(Default)]
struct SetJudges {
    controlled: Vec<PathBuf>,
    kits: Vec<PathBuf>,
    scan: Option<Result<FolderScan, String>>,
}

impl ArtifactJudges for SetJudges {
    fn held_by_us(&self, location: &Path) -> bool {
        self.controlled.iter().any(|held| held == location)
    }
    fn holds_a_kit(&self, folder: &Path) -> io::Result<bool> {
        Ok(self.kits.iter().any(|kit| kit == folder))
    }
    fn held_aside(&self, _location: &Path) -> io::Result<Vec<PathBuf>> {
        Ok(Vec::new())
    }
    fn being_removed(&self, _location: &Path) -> io::Result<Vec<PathBuf>> {
        Ok(Vec::new())
    }
    fn scan_folder(&self, _folder: &Path) -> Result<FolderScan, String> {
        self.scan.clone().unwrap_or_else(|| Ok(FolderScan { files: 1, scanned_clean: true, ..FolderScan::default() }))
    }
}

fn host_in(isolated: &Isolated) -> HostFacts {
    HostFacts {
        home: isolated.root().join("home"),
        environment: Environment::from_variables(Default::default()),
        temp_folder: isolated.root().join("tmp"),
        shared_temp_folder: isolated.root().join("shared-tmp"),
        other_shared_temp_folders: vec![isolated.root().join("var-tmp")],
        posix_install_prefixes: vec![isolated.root().join("usr-local")],
        working_folder: isolated.root().to_path_buf(),
        host_name: Some(SurrogateText::Text("box.example".into())),
        user_name: Some(SurrogateText::from("dev")),
        windows: false,
    }
}

fn ids(found: &[HygieneIssue]) -> Vec<&str> {
    found.iter().map(|finding| finding.id.as_str()).collect()
}

#[test]
fn a_lone_global_folder_is_a_weak_indicator_and_a_clean_scan_keeps_it_one() {
    let isolated = Isolated::new("host-artifacts-lone").expect("sandbox");
    isolated.folder("home/.node_modules").expect("folder");
    let host = host_in(&isolated);
    let before = check_host_artifacts(&host, &SetJudges::default(), false);
    assert_eq!(ids(&before), ["host-drop-artifact-weak"]);
    assert_eq!(before[0].remediation.with_surrogates_replaced(), "Run `saw audit --verify`.");
    let scanned = check_host_artifacts(&host, &SetJudges::default(), true);
    assert!(scanned[0].detail.with_surrogates_replaced().ends_with("A scan found no markers. The program that used them can be the harmful part."));
}

#[test]
fn a_scan_that_does_not_run_is_reported_beside_the_weak_indicator() {
    let isolated = Isolated::new("host-artifacts-blocked").expect("sandbox");
    isolated.folder("home/.node_modules").expect("folder");
    let judges = SetJudges { scan: Some(Err("MemoryError".into())), ..SetJudges::default() };
    let found = check_host_artifacts(&host_in(&isolated), &judges, true);
    assert_eq!(ids(&found), ["host-drop-artifact-weak", "host-artifact-scan-blocked"]);
    assert!(found[1].detail.with_surrogates_replaced().contains("(MemoryError)"));
}

#[test]
fn a_project_in_a_global_folder_is_staging_and_a_flat_store_stays_weak() {
    let isolated = Isolated::new("host-artifacts-project").expect("sandbox");
    isolated.folder("home/.node_modules/left-pad").expect("folder");
    let host = host_in(&isolated);
    assert_eq!(ids(&check_host_artifacts(&host, &SetJudges::default(), false)), ["host-drop-artifact-weak"]);
    isolated.folder("home/.node_modules/node_modules/left-pad").expect("folder");
    let found = check_host_artifacts(&host, &SetJudges::default(), false);
    assert_eq!(ids(&found), ["host-drop-artifacts-staging"]);
    assert_eq!(found[0].title.with_surrogates_replaced(), "A project is installed where Node loads global modules from");
    let scanned = check_host_artifacts(&host, &SetJudges::default(), true);
    assert!(scanned[0].detail.with_surrogates_replaced().ends_with("A scan of what it holds found no worm markers. The program that used them can be the harmful part."));
    let infected = SetJudges { scan: Some(Ok(FolderScan { files: 3, markers: vec!["m".into()], ..FolderScan::default() })), ..SetJudges::default() };
    assert_eq!(ids(&check_host_artifacts(&host, &infected, true)), ["host-artifact-content-infected"]);
    let controlled = SetJudges { controlled: vec![host.home.join(".node_libraries")], ..SetJudges::default() };
    assert_eq!(ids(&check_host_artifacts(&host, &controlled, false)), ["host-drop-artifact-outside-a-control"]);
}

#[test]
fn two_places_of_one_toolchain_are_staging_and_markers_raise_them() {
    let isolated = Isolated::new("host-artifacts-staging").expect("sandbox");
    isolated.folder("home/.node_modules").expect("folder");
    isolated.folder("home/.node_libraries").expect("folder");
    let host = host_in(&isolated);
    let found = check_host_artifacts(&host, &SetJudges::default(), false);
    assert_eq!(ids(&found), ["host-drop-artifacts-staging"]);
    assert!(found[0].detail.with_surrogates_replaced().starts_with("2 places."));
    let infected = SetJudges { scan: Some(Ok(FolderScan { files: 3, markers: vec!["m".into()], ..FolderScan::default() })), ..SetJudges::default() };
    let raised = check_host_artifacts(&host, &infected, true);
    assert_eq!(raised[0].detail.with_surrogates_replaced(), "1 confirmed marker(s) in 3 files. There is worm code on this host.");
}

#[test]
fn a_named_exfil_archive_is_a_live_compromise() {
    let isolated = Isolated::new("host-artifacts-archive").expect("sandbox");
    isolated.file("home/box$dev.tgz", b"x").expect("file");
    let found = check_host_artifacts(&host_in(&isolated), &SetJudges::default(), false);
    assert_eq!(ids(&found), ["host-drop-artifacts"]);
    assert_eq!(found[0].detail.with_surrogates_replaced(), "1 of them. Treat as a possible live compromise.");
}

#[test]
fn a_named_exfil_archive_in_the_temporary_folder_kept_past_a_restart_is_a_live_compromise() {
    let isolated = Isolated::new("host-artifacts-lasting-temp").expect("sandbox");
    isolated.file("var-tmp/box$dev.tgz", b"x").expect("file");
    let found = check_host_artifacts(&host_in(&isolated), &SetJudges::default(), false);
    assert_eq!(ids(&found), ["host-drop-artifacts"]);
    assert_eq!(found[0].detail.with_surrogates_replaced(), "1 of them. Treat as a possible live compromise.");
}

#[test]
fn a_controlled_sibling_leaves_the_other_location_outside_a_control() {
    let isolated = Isolated::new("host-artifacts-control").expect("sandbox");
    isolated.folder("home/.node_modules").expect("folder");
    let host = host_in(&isolated);
    let judges = SetJudges { controlled: vec![host.home.join(".node_libraries")], ..SetJudges::default() };
    assert_eq!(ids(&check_host_artifacts(&host, &judges, false)), ["host-drop-artifact-outside-a-control"]);
}

#[test]
fn an_npm_cache_holding_only_its_own_bookkeeping_does_not_raise_the_grade() {
    let isolated = Isolated::new("host-artifacts-cache").expect("sandbox");
    isolated.folder("tmp/.npm/_cacache").expect("folder");
    isolated.folder("home/.node_modules").expect("folder");
    let host = host_in(&isolated);
    assert_eq!(ids(&check_host_artifacts(&host, &SetJudges::default(), false)), ["host-drop-artifact-weak"]);
    isolated.folder("tmp/.npm/left-here").expect("folder");
    assert_eq!(ids(&check_host_artifacts(&host, &SetJudges::default(), false)), ["host-drop-artifacts-staging"]);
}

#[test]
fn a_staging_kit_in_a_global_folder_comes_first() {
    let isolated = Isolated::new("host-artifacts-kit").expect("sandbox");
    let host = host_in(&isolated);
    let judges = SetJudges { kits: vec![host.home.join(".node_modules")], ..SetJudges::default() };
    let found = check_host_artifacts(&host, &judges, false);
    assert_eq!(ids(&found), ["host-worm-staging-kit"]);
    assert_eq!(found[0].detail.with_surrogates_replaced(), "That worm ran on this host at some point.");
}

#[cfg(unix)]
#[test]
fn an_unreadable_global_folder_is_reported_not_cleared() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    let isolated = Isolated::new("host-artifacts-locked").expect("sandbox");
    let locked = isolated.folder("home/.node_modules/inner").expect("folder");
    let outer = locked.parent().expect("parent").to_path_buf();
    fs::set_permissions(&outer, fs::Permissions::from_mode(0o000)).expect("locked");
    let found = check_host_artifacts(&host_in(&isolated), &SetJudges::default(), false);
    fs::set_permissions(&outer, fs::Permissions::from_mode(0o755)).expect("unlocked");
    if saw_platform::account::effective_user_id() != 0 {
        assert_eq!(ids(&found), ["persistence-surface-unverified"]);
        assert!(found[0].detail.with_surrogates_replaced().ends_with(&format!("{}.", outer.display())));
    }
}

#[test]
fn a_declared_prefix_is_looked_in_only_when_absolute_and_normal() {
    let isolated = Isolated::new("host-artifacts-prefix").expect("sandbox");
    let mut host = host_in(&isolated);
    let prefix = isolated.root().join("prefix");
    for (declared, looked_in) in [(prefix.display().to_string(), true), (format!("{}/", prefix.display()), false), (".".to_string(), false)] {
        host.environment = Environment::from_variables([("PREFIX".to_string(), declared)].into());
        assert_eq!(global_folders(&host).contains(&prefix.join("lib").join("node")), looked_in);
    }
}

#[test]
fn the_check_runs_as_an_audit_check_and_says_what_it_found() {
    let isolated = Isolated::new("host-artifacts-outcome").expect("sandbox");
    let host = host_in(&isolated);
    isolated.folder("home/.node_modules").expect("folder");
    let outcome = host_drop_files_outcome(&host, &SetJudges::default(), false);
    assert_eq!((outcome.label.as_str(), outcome.state), ("host drop-files", CheckState::Found));
}

#[test]
fn the_facts_of_this_host_come_from_its_environment() {
    let isolated = Isolated::new("host-artifacts-facts").expect("sandbox");
    let facts = HostFacts::of_this_host(isolated.sandbox().env().clone(), isolated.root().to_path_buf());
    assert_eq!(facts.home, isolated.root().join("home"));
    assert_eq!(facts.temp_folder, isolated.root().join("tmp"));
    assert_eq!(facts.windows, cfg!(windows));
}

#[test]
fn a_real_host_shares_slash_tmp_and_installs_node_under_the_usual_prefixes() {
    let isolated = Isolated::new("host-artifacts-real-places").expect("sandbox");
    let facts = HostFacts::of_this_host(isolated.sandbox().env().clone(), isolated.root().to_path_buf());
    assert_eq!(facts.shared_temp_folder, PathBuf::from(format!("{MAIN_SEPARATOR_STR}tmp")));
    let others: Vec<PathBuf> = if cfg!(windows) { Vec::new() } else { ["/var/tmp", "/private/tmp", "/dev/shm"].iter().map(PathBuf::from).collect() };
    assert_eq!(facts.other_shared_temp_folders, others);
    let prefixes: Vec<PathBuf> = ["/usr/local", "/usr", "/opt/homebrew", "/opt/local"].iter().map(PathBuf::from).collect();
    assert_eq!(facts.posix_install_prefixes, prefixes);
}
