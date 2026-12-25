//! A copy of a program takes an older one's place, even one still running on Windows, and the mark
//! beside it turns saw's check on for its folder alone.

use std::env;
use std::fs;

use saw_platform::programs::placed_copy::{Removal, path_without_turned_on_folders, place_copy, remove_copy, same_contents, turn_off_in, turn_on_in, turned_on_in};
use saw_platform::sandbox::Isolated;

#[test]
fn a_copy_is_brought_up_to_date_and_removed() {
    let isolated = Isolated::new("placed-copy").unwrap();
    let (older, newer) = (isolated.file("older", b"one").unwrap(), isolated.file("newer", b"two").unwrap());
    let copy = isolated.folder("bin").unwrap().join("git.exe");
    place_copy(&older, &copy).unwrap();
    assert!(same_contents(&older, &copy) && !same_contents(&newer, &copy));
    place_copy(&newer, &copy).unwrap();
    assert!(same_contents(&newer, &copy));
    assert_eq!(fs::read_dir(copy.parent().unwrap()).unwrap().count(), 1, "nothing is left beside it");
    assert_eq!(remove_copy(&copy), Removal { there_was_one: true, left: Vec::new() });
    assert_eq!(remove_copy(&copy), Removal::default());
    assert!(!copy.exists());
}

#[test]
fn an_older_copy_that_stays_is_named() {
    let isolated = Isolated::new("placed-copy-older").unwrap();
    let bin = isolated.folder("bin").unwrap();
    let older = isolated.folder("bin/git.exe.old").unwrap();
    isolated.file("bin/git.exe.old/held", b"x").unwrap();
    assert_eq!(remove_copy(&bin.join("git.exe")), Removal { there_was_one: true, left: vec![older] });
}

#[test]
fn the_mark_turns_the_check_on_for_its_own_folder() {
    let isolated = Isolated::new("placed-copy-mark").unwrap();
    let (saws, other) = (isolated.folder("saws").unwrap(), isolated.folder("other").unwrap());
    turn_on_in(&saws).unwrap();
    assert!(turned_on_in(&saws) && !turned_on_in(&other));
    let path = env::join_paths([&saws, &other]).unwrap();
    assert_eq!(path_without_turned_on_folders(&path), other.as_os_str());
    turn_off_in(&saws).unwrap();
    turn_off_in(&saws).unwrap();
    assert!(!turned_on_in(&saws));
    assert_eq!(path_without_turned_on_folders(&path), path);
}

#[cfg(windows)]
#[test]
fn a_running_copy_gives_its_place_to_a_new_one() {
    use saw_platform::programs::{Runner, SystemRunner};
    use std::time::Duration;
    let isolated = Isolated::new("placed-copy-running").unwrap();
    let shell = std::path::PathBuf::from(format!("{}\\System32\\cmd.exe", saw_platform::system_programs::windows_system_root()));
    let copy = isolated.folder("bin").unwrap().join("git.exe");
    let started = isolated.root().join("started");
    let newer = isolated.file("newer", b"two").unwrap();
    place_copy(&shell, &copy).unwrap();
    let argv = [copy.display().to_string(), "/c".into(), format!("echo started> {} & ping -n 6 127.0.0.1", started.display())];
    std::thread::scope(|scope| {
        let running = scope.spawn(|| SystemRunner { timeout: Duration::from_secs(60) }.run(&argv, None));
        while !started.exists() {
            assert!(!running.is_finished(), "the copy did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
        place_copy(&newer, &copy).unwrap();
        assert!(same_contents(&newer, &copy));
        running.join().unwrap().unwrap();
    });
    assert!(remove_copy(&copy).left.is_empty());
    assert_eq!(fs::read_dir(copy.parent().unwrap()).unwrap().count(), 0);
}
