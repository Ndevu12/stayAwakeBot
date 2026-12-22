//! On Windows, harden holds what is where a denial goes, moves it aside and back, places the denial,
//! and deletes a known staging kit, refusing a link or junction on the way or at the name.
#![cfg(windows)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_act::hold_aside::{hold, move_aside, put_back_this, seen_at};
use saw_act::host_denial::{DenialActs, apply_one, remove_one};
use saw_act::remove_kit::{StagingKitTest, remove};
use saw_model::host_denials::DenialState;
use saw_platform::host_denial::{HostRights, clear_immutable};
use saw_platform::programs::{Runner, SystemRunner};
use saw_platform::sandbox::Isolated;
use saw_utils::data_value::Value;
use saw_utils::local_time::Now;

const NOW: Now = Now { utc_microseconds: 1_797_416_430_123_456, local_offset_seconds: 0 };
const KIT: &[u8] = br#"{"dependencies": {"axios": "1"}}"#;

/// A kit is a `package.json` holding only `dependencies`.
struct OnlyDependencies;

impl StagingKitTest for OnlyDependencies {
    fn manifests(&self) -> Result<BTreeSet<String>, String> {
        Ok(BTreeSet::from(["package.json".to_string()]))
    }
    fn is_a_kit(&self, _manifest: &str, held: &Value) -> Result<bool, String> {
        Ok(held.as_map().is_some_and(|entries| entries.len() == 1) && held.get("dependencies").is_some())
    }
    fn holds_a_kit(&self, folder: &Path) -> Result<bool, String> {
        Ok(fs::read_to_string(folder.join("package.json")).is_ok_and(|text| text.contains("dependencies")))
    }
}

fn junction(link: &Path, target: &Path) {
    let shell = format!("{}\\System32\\cmd.exe", saw_platform::system_programs::windows_system_root());
    let mut argv = [shell.as_str(), "/c", "mklink", "/J"].map(String::from).to_vec();
    argv.extend([link.display().to_string(), target.display().to_string()]);
    let made = SystemRunner { timeout: Duration::from_secs(20) }.run(&argv, None).expect("mklink ran");
    assert_eq!(made, Some(0), "the junction was made");
}

fn moved_aside(sandbox: &Isolated, place: &Path) -> PathBuf {
    let held = hold(place).expect("held");
    let rights = HostRights::of_this_process(sandbox.sandbox().env());
    let moved = move_aside(place, &held, &NOW, &rights, &sandbox.root().join("held-aside.json"));
    assert!(!moved.mismatch && moved.not_recorded.is_none(), "{:?}", moved.not_recorded);
    assert!(fs::symlink_metadata(place).is_err());
    moved.held.expect("moved aside")
}

#[test]
fn a_folder_and_a_file_are_moved_aside_and_put_back() {
    let sandbox = Isolated::new("harden-windows-aside").expect("sandbox");
    let folder = sandbox.file("home/place/payload.js", b"x").expect("file").parent().expect("folder").to_path_buf();
    let aside = moved_aside(&sandbox, &folder);
    assert!(aside.join("payload.js").is_file());
    assert!(put_back_this(&folder, &aside, &seen_at(&aside).expect("seen")));
    assert!(folder.join("payload.js").is_file());
    let file = sandbox.file("home/file", b"x").expect("file");
    assert_eq!(fs::read(moved_aside(&sandbox, &file)).expect("read"), b"x");
}

#[test]
fn a_junction_is_moved_aside_itself_and_nothing_is_held_through_one() {
    let sandbox = Isolated::new("harden-windows-junction").expect("sandbox");
    let real = sandbox.file("real/place/KEEPME", b"x").expect("file").parent().and_then(Path::parent).expect("folder").to_path_buf();
    let linked = sandbox.root().join("linked");
    junction(&linked, &real);
    assert!(hold(&linked.join("place")).is_none());
    let aside = moved_aside(&sandbox, &linked);
    assert!(fs::symlink_metadata(&aside).expect("moved").file_type().is_symlink());
    assert_eq!(fs::read(real.join("place").join("KEEPME")).expect("untouched"), b"x");
}

#[test]
fn a_denial_is_placed_refuses_what_arrives_and_is_taken_back() {
    let sandbox = Isolated::new("harden-windows-denial").expect("sandbox");
    let place = sandbox.folder("home").expect("folder").join(".node_modules");
    let rights = HostRights::of_this_process(sandbox.sandbox().env());
    let acts = DenialActs {
        rights: &rights,
        kits: &OnlyDependencies,
        now: &NOW,
        capture_dir: sandbox.root().join("captured"),
        hold_record: sandbox.root().join("held-aside.json"),
    };
    let placed = apply_one(&acts, &place).expect("applied");
    let refused = fs::write(place.join("payload.js"), b"x").is_err();
    let taken_back = remove_one(&acts, &place);
    clear_immutable(&place);
    assert!(matches!(placed.state, DenialState::Enforcing | DenialState::EnforcingAsYou), "{placed:?}");
    assert!(refused, "nothing can be written into it");
    assert_eq!(taken_back.state, DenialState::Removed, "{taken_back:?}");
    assert!(!place.exists());
}

#[test]
fn a_kit_is_deleted_with_its_facts_kept_and_what_a_junction_in_it_leads_to_is_untouched() {
    let sandbox = Isolated::new("harden-windows-kit").expect("sandbox");
    let kit = sandbox.file("home/kit/package.json", KIT).expect("file").parent().expect("folder").to_path_buf();
    let read_only = sandbox.file("home/kit/node_modules/axios/index.js", b"x").expect("file");
    let mut permissions = fs::metadata(&read_only).expect("found").permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&read_only, permissions).expect("marked read-only");
    let kept = sandbox.file("victim/KEEPME", b"x").expect("file");
    junction(&kit.join("node_modules").join("trap"), kept.parent().expect("folder"));
    let captured = sandbox.root().join("captured");
    let rights = HostRights::of_this_process(sandbox.sandbox().env());
    let done = remove(&kit, &captured, None, &NOW, &OnlyDependencies, &rights).expect("removed");
    assert!(done.removed && done.left.is_none() && !done.mismatch, "{done:?}");
    assert_eq!(fs::read_dir(kit.parent().expect("home")).expect("read").count(), 0);
    let record = fs::read_to_string(captured.join("staging-kit-20261216T102030Z.json")).expect("recorded");
    assert!(record.starts_with("{\n  \"found_at\": \"2026-12-16T10:20:30.123456+00:00\",\n  \"created\": \"20"), "{record}");
    assert_eq!(fs::read(&kept).expect("untouched"), b"x");
}

#[test]
fn a_kit_at_or_through_a_junction_is_left_alone() {
    let sandbox = Isolated::new("harden-windows-kit-junction").expect("sandbox");
    let manifest = sandbox.file("real/kit/package.json", KIT).expect("file");
    let real = manifest.parent().and_then(Path::parent).expect("folder");
    let (linked, named) = (sandbox.root().join("linked"), sandbox.root().join("named"));
    junction(&linked, real);
    junction(&named, &real.join("kit"));
    let rights = HostRights::of_this_process(sandbox.sandbox().env());
    for place in [linked.join("kit"), named] {
        let done = remove(&place, &sandbox.root().join("captured"), None, &NOW, &OnlyDependencies, &rights).expect("looked at");
        assert!(!done.removed && done.left.is_none() && !done.mismatch, "{done:?}");
    }
    assert!(manifest.is_file());
}
