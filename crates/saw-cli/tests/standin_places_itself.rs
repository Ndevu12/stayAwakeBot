#![cfg(unix)]
//! Run by its own name, the stand-in places links to itself ahead of the real git and gh, turns
//! itself on for new shells, and takes it all back, touching only its own block in a shell file.

mod support;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::{real_git, run_in, sandbox_variables, variable, Output, STANDIN};

struct Home {
    sandbox: Isolated,
    home: PathBuf,
    git_folder: PathBuf,
}

impl Home {
    fn new(name: &str) -> Home {
        let sandbox = Isolated::new(&format!("standin-place-{name}")).unwrap();
        let home = sandbox.root().join("home");
        fs::create_dir_all(home.join("bin")).unwrap();
        fs::write(home.join("bin/saw"), "#!/bin/sh\n").unwrap();
        let git_folder = sandbox.folder("git").unwrap();
        std::os::unix::fs::symlink(real_git(&sandbox), git_folder.join("git")).unwrap();
        Home { sandbox, home, git_folder }
    }

    fn variables(&self, path: OsString) -> Vec<(OsString, OsString)> {
        let mut variables = sandbox_variables(&self.sandbox);
        variables.push(variable("PATH", path));
        variables
    }

    /// Run a placement action naming saw by a path in the home.
    fn admin(&self, action: &str, saw: &str) -> Output {
        let saw = self.home.join(saw).display().to_string();
        run_in(Path::new(STANDIN), &[action, "--saw", &saw], &self.home, &self.variables(self.git_folder.clone().into()))
    }

    fn shim(&self) -> PathBuf {
        self.home.join(".config/saw/govern/bin")
    }

    fn activate(&self) -> PathBuf {
        self.home.join(".config/saw/govern/activate.sh")
    }
}

#[test]
fn install_places_the_shim_and_turns_it_on_then_uninstall_takes_it_back() {
    let h = Home::new("roundtrip");
    fs::write(h.home.join(".zshrc"), "export FOO=1\n").unwrap();
    assert!(h.admin("install", "bin/saw").success());
    assert!(h.shim().join("git").symlink_metadata().unwrap().file_type().is_symlink());
    assert_eq!(fs::read_link(h.shim().join("git")).unwrap(), PathBuf::from(STANDIN));
    let activate = fs::read_to_string(h.activate()).unwrap();
    assert!(activate.contains("SAW_GOVERN_SYSTEM=1"));
    assert!(activate.contains(&format!("SAW_BIN='{}'", h.home.join("bin/saw").display())));
    let rc = fs::read_to_string(h.home.join(".zshrc")).unwrap();
    assert!(rc.contains("export FOO=1"), "the operator's own lines are kept");
    assert!(rc.contains("# >>> saw govern >>>"));

    assert!(h.admin("uninstall", "bin/saw").success());
    assert!(!h.shim().join("git").exists());
    assert!(!h.activate().exists());
    assert_eq!(fs::read_to_string(h.home.join(".zshrc")).unwrap(), "export FOO=1\n", "uninstall restores the shell file exactly");
}

#[test]
fn installing_twice_leaves_one_block_and_creates_profile_when_none_exists() {
    let h = Home::new("idempotent");
    assert!(h.admin("install", "bin/saw").success());
    assert!(h.admin("install", "bin/saw").success());
    let rc = fs::read_to_string(h.home.join(".profile")).unwrap();
    assert_eq!(rc.matches("# >>> saw govern >>>").count(), 1);
}

#[test]
fn install_naming_no_saw_that_exists_changes_nothing() {
    let h = Home::new("no-saw");
    let refused = h.admin("install", "bin/missing-saw");
    assert!(!refused.success());
    assert!(refused.said().contains("cannot tell where saw is installed"), "{}", refused.said());
    assert!(!h.shim().exists(), "no link is placed");
    assert!(!h.activate().exists(), "no terminal is turned on");
    assert!(!h.home.join(".profile").exists());
}

#[test]
fn status_reports_not_installed_then_installed() {
    let h = Home::new("status");
    let before = h.admin("status", "bin/saw");
    assert!(String::from_utf8_lossy(&before.stdout).contains("not installed"));
    h.admin("install", "bin/saw");
    let after = h.admin("status", "bin/saw");
    assert!(String::from_utf8_lossy(&after.stdout).contains("terminals"));
}

#[test]
fn a_shim_link_first_on_path_runs_the_real_git_not_itself() {
    let h = Home::new("no-recurse");
    let shim = h.sandbox.folder("shim").unwrap();
    std::os::unix::fs::symlink(STANDIN, shim.join("git")).unwrap();
    let path = std::env::join_paths([&shim, &h.git_folder]).unwrap();
    let mut variables = h.variables(path);
    variables.push(variable("SAW_GOVERN_SYSTEM", "1"));
    let out = run_in(&shim.join("git"), &["--version"], &h.home, &variables);
    assert!(out.success(), "{}", out.said());
    assert!(String::from_utf8_lossy(&out.stdout).contains("git version"), "the real git must run, not the stand-in looping");
}

/// Run a command in a shell that read the activate file twice, some folders put first on PATH in between.
fn in_a_nested_shell(h: &Home, put_first: &Path, command: &str) -> Output {
    let read = format!(". '{}'", h.activate().display());
    let typed = format!("{read}; PATH='{}':$PATH; {command}; {read}; {command}", put_first.display());
    run_in(Path::new("/bin/sh"), &["-c", &typed], &h.home, &h.variables(std::env::join_paths([h.git_folder.as_path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap()))
}

#[test]
fn status_names_the_git_a_shell_runs_when_another_comes_first() {
    let h = Home::new("another-first");
    std::os::unix::fs::symlink(real_git(&h.sandbox), h.git_folder.join("gh")).unwrap();
    assert!(h.admin("install", "bin/saw").success());
    let first = h.sandbox.folder("first").unwrap();
    std::os::unix::fs::symlink(real_git(&h.sandbox), first.join("git")).unwrap();
    let out = in_a_nested_shell(&h, &first, &format!("'{STANDIN}' status"));
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    let lines: Vec<&str> = said.lines().filter(|line| line.contains("this shell")).collect();
    let other = format!("  this shell: off for git, it runs {}", first.join("git").display());
    assert_eq!(lines, ["  this shell: on for gh", &other, "  this shell: on"], "{}", out.said());
}

#[test]
fn a_new_shell_runs_saws_git_again_after_another_folder_came_first() {
    let h = Home::new("first-again");
    assert!(h.admin("install", "bin/saw").success());
    let out = in_a_nested_shell(&h, &h.git_folder, "command -v git");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(said.lines().collect::<Vec<_>>(), [h.git_folder.join("git").display().to_string(), h.shim().join("git").display().to_string()], "{}", out.said());
}

/// Install in a home that holds some startup files, for the shell the operator uses. Gives the home, what saw said and the files that turn the check on.
fn installed_for(shell: &str, zdotdir: Option<&str>, present: &[&str]) -> (Home, Output, Vec<String>) {
    let h = Home::new(&format!("shell-{shell}-{}", present.join("")));
    for name in present {
        fs::write(h.home.join(name), "export FOO=1\n").unwrap();
    }
    let mut variables = h.variables(h.git_folder.clone().into());
    variables.push(variable("SHELL", format!("/usr/bin/{shell}")));
    if let Some(folder) = zdotdir {
        fs::create_dir_all(h.home.join(folder)).unwrap();
        variables.push(variable("ZDOTDIR", h.home.join(folder)));
    }
    let saw = h.home.join("bin/saw").display().to_string();
    let out = run_in(Path::new(STANDIN), &["install", "--saw", &saw], &h.home, &variables);
    assert!(out.success(), "{}", out.said());
    let names = ["zsh/.zshrc", ".zshrc", ".bashrc", ".bash_profile", ".bash_login", ".profile"];
    let on = names.iter().filter(|name| fs::read_to_string(h.home.join(name)).is_ok_and(|text| text.contains("# >>> saw govern >>>")));
    let on = on.map(|name| name.to_string()).collect();
    (h, out, on)
}

#[test]
fn install_turns_the_check_on_in_the_files_a_new_terminal_reads() {
    for (shell, zdotdir, present, expected) in [
        ("zsh", None, &[][..], &[".zshrc"][..]),
        ("zsh", None, &[".profile"], &[".zshrc", ".profile"]),
        ("zsh", None, &[".bashrc"], &[".zshrc", ".bashrc"]),
        ("zsh", Some("zsh"), &[], &["zsh/.zshrc"]),
        ("bash", None, &[], &[".bashrc", ".profile"]),
        ("bash", None, &[".zshrc"], &[".zshrc", ".bashrc", ".profile"]),
        ("bash", None, &[".bash_profile"], &[".bashrc", ".bash_profile"]),
        ("bash", None, &[".bashrc", ".bash_login"], &[".bashrc", ".bash_login"]),
        ("sh", None, &[".bashrc"], &[".bashrc", ".profile"]),
        ("fish", None, &[".bashrc"], &[".bashrc"]),
    ] {
        let (_, out, on) = installed_for(shell, zdotdir, present);
        assert_eq!(on, expected, "{shell} in a home with {present:?}: {}", out.said());
        assert_eq!(out.said().contains("not on for new fish terminals"), shell == "fish", "{}", out.said());
    }
}

#[test]
fn a_new_terminal_runs_saws_git_as_a_login_shell_or_not() {
    let shells: Vec<PathBuf> = ["/bin/bash", "/bin/zsh"].iter().map(PathBuf::from).filter(|shell| shell.is_file()).collect();
    assert!(!shells.is_empty(), "this test needs bash or zsh");
    for shell in shells {
        let name = shell.file_name().unwrap().to_str().unwrap().to_owned();
        for present in [&[][..], &[".profile"], &[".bash_profile"], &[".bashrc", ".bash_login"], &[".zprofile"], &[".zshrc"]] {
            let (h, _, _) = installed_for(&name, None, present);
            let path = std::env::join_paths([h.git_folder.as_path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap();
            for kind in ["-ic", "-lic"] {
                let out = run_in(&shell, &[kind, "command -v git"], &h.home, &h.variables(path.clone()));
                let found = String::from_utf8_lossy(&out.stdout).lines().last().unwrap_or_default().to_owned();
                assert_eq!(found, h.shim().join("git").display().to_string(), "{name} {kind} in a home with {present:?}: {}", out.said());
            }
        }
    }
}

#[test]
fn uninstall_takes_the_block_out_of_every_startup_file() {
    let (h, _, on) = installed_for("bash", None, &[".zshrc", ".bash_profile", ".bash_login", ".profile"]);
    assert_eq!(on, [".zshrc", ".bashrc", ".bash_profile", ".bash_login", ".profile"]);
    assert!(h.admin("uninstall", "bin/saw").success());
    for name in &on {
        assert!(!fs::read_to_string(h.home.join(name)).unwrap().contains("saw govern"), "{name}");
    }
}
