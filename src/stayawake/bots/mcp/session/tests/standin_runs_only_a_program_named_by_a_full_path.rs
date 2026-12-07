//! The stand-in runs the real git or saw a setting names if the setting holds a full path. A setting
//! that does not is never read against the folder the stand-in runs in: the stand-in finds the
//! program on PATH instead and says once which setting it did not use.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

mod common;
use common::real_git;

const STANDIN: &str = env!("CARGO_BIN_EXE_saw-git-standin");

fn folder(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("saw-full-path-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn plant_a_program(at: &Path) {
    fs::copy(std::env::current_exe().unwrap(), at).unwrap();
}

fn as_git(here: &Path, path: &OsString, real_git_setting: &OsString) -> Command {
    let mut command = Command::new(STANDIN);
    command
        .arg("--version")
        .current_dir(here)
        .env("SAW_STANDIN_TOOL", "git")
        .env("PATH", path)
        .env("SAW_REAL_GIT", real_git_setting)
        .env_remove("SAW_GOVERN_HOLDING")
        .env_remove("SAW_GOVERN_SYSTEM")
        .env_remove("SAW_BIN")
        .stdin(Stdio::null());
    command
}

fn times_named(output: &Output, setting: &str) -> usize {
    String::from_utf8_lossy(&output.stderr).matches(setting).count()
}

fn git_version(git: &Path) -> Vec<u8> {
    Command::new(git).arg("--version").stdin(Stdio::null()).output().unwrap().stdout
}

#[test]
fn a_real_git_setting_that_is_not_a_full_path_is_not_run_and_the_git_on_path_is() {
    let git = real_git();
    let here = folder("relative-git");
    let planted = format!("planted-git{}", std::env::consts::EXE_SUFFIX);
    plant_a_program(&here.join(&planted));
    let path = std::env::join_paths([git.parent().unwrap()]).unwrap();
    for setting in [planted.clone(), format!(".{}{planted}", std::path::MAIN_SEPARATOR)] {
        let through = as_git(&here, &path, &OsString::from(&setting)).output().unwrap();
        assert!(through.status.success(), "{setting}: {}", String::from_utf8_lossy(&through.stderr));
        assert_eq!(through.stdout, git_version(&git), "{setting}");
        assert_eq!(times_named(&through, "SAW_REAL_GIT"), 1, "{}", String::from_utf8_lossy(&through.stderr));
    }
}

#[test]
fn a_real_git_setting_that_is_a_full_path_still_wins_over_path() {
    let git = real_git();
    let here = folder("full-git");
    let on_path = here.join("on-path");
    fs::create_dir_all(&on_path).unwrap();
    plant_a_program(&on_path.join(format!("git{}", std::env::consts::EXE_SUFFIX)));
    let path = std::env::join_paths([&on_path]).unwrap();
    let through = as_git(&here, &path, &git.clone().into_os_string()).output().unwrap();
    assert!(through.status.success(), "{}", String::from_utf8_lossy(&through.stderr));
    assert_eq!(through.stdout, git_version(&git));
    assert_eq!(times_named(&through, "SAW_REAL_GIT"), 0);
}

#[cfg(unix)]
#[test]
fn a_saw_setting_that_is_not_a_full_path_is_not_run_and_the_saw_on_path_is() {
    use std::os::unix::fs::PermissionsExt;
    let script = |at: &Path, body: String| {
        fs::write(at, body).unwrap();
        fs::set_permissions(at, fs::Permissions::from_mode(0o755)).unwrap();
    };
    let here = fs::canonicalize(folder("relative-saw")).unwrap();
    let on_path = here.join("on-path");
    fs::create_dir_all(&on_path).unwrap();
    let (planted_log, on_path_log, real_log) = (here.join("planted.log"), here.join("on-path.log"), here.join("real.log"));
    script(&here.join("fake-saw"), format!("#!/bin/sh\necho \"$@\" >> {planted_log:?}\nexit 1\n"));
    script(
        &on_path.join("saw"),
        format!("#!/bin/sh\necho \"$@\" >> {on_path_log:?}\n\
                 echo '{{\"passthrough\":true,\"reason\":\"the command brings no files in\"}}'\n"),
    );
    script(&here.join("real-git"), format!("#!/bin/sh\necho \"$@\" >> {real_log:?}\n"));
    for setting in ["fake-saw", "./fake-saw"] {
        for log in [&planted_log, &on_path_log, &real_log] {
            let _ = fs::remove_file(log);
        }
        let through = Command::new(STANDIN)
            .arg("pull")
            .current_dir(&here)
            .env("SAW_STANDIN_TOOL", "git")
            .env("SAW_REAL_GIT", here.join("real-git"))
            .env("SAW_BIN", setting)
            .env("PATH", &on_path)
            .env("SAW_GOVERN_HOLDING", here.join("holding"))
            .env_remove("SAW_GOVERN_SYSTEM")
            .env_remove("SAW_GOVERN_DECISION")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&through.stderr);
        assert!(!planted_log.exists(), "{setting}: the saw named by a path that is not a full one ran");
        assert!(fs::read_to_string(&on_path_log).unwrap_or_default().contains("govern"), "{setting}: {said}");
        assert_eq!(times_named(&through, "SAW_BIN"), 1, "{setting}: {said}");
    }
}
