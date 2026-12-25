//! Tests that a fix names what it finds behind a link in the checkout.

#![cfg(unix)]

mod support;
#[path = "../../saw-platform/tests/support/unix_socket.rs"]
mod unix_socket;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::kept::Home;
use support::loader_sample::payload;
use support::run_in;

const SAW: &str = env!("CARGO_BIN_EXE_saw");
const PAYLOAD: &str = "lib/born.js";
const CLEAN: &str = "your checkout is clean";
const NONE_CONFIRMED: &str = "your checkout has no confirmed finding left";
const LINK_TO_REVIEW: &str = "• lib  (symlink-escapes-repo)";

/// Write a file, making its folder.
fn write(place: PathBuf, content: &str) {
    fs::create_dir_all(place.parent().unwrap()).unwrap();
    fs::write(place, content).unwrap();
}

/// Make a link, making the folder it stands in.
fn link(target: &str, place: PathBuf) {
    fs::create_dir_all(place.parent().unwrap()).unwrap();
    symlink(target, place).unwrap();
}

/// Commit everything in the repository.
fn commit(home: &Home, repo: &Path) {
    home.real(repo, &["add", "-A"]);
    home.real(repo, &["commit", "-q", "-m", "files"]);
}

/// A repository whose last commit holds a payload, with a folder beside it for what lies outside.
fn infected(name: &str) -> (Home, PathBuf, PathBuf) {
    let home = Home::new(Isolated::new(name).unwrap());
    let repo = home.repository("project");
    write(repo.join(PAYLOAD), &payload());
    commit(&home, &repo);
    let outside = home.dir.join("outside");
    fs::create_dir_all(&outside).unwrap();
    (home, repo, outside)
}

/// Give what `saw fix` says in a repository.
fn fixed(home: &Home, repo: &Path) -> String {
    let done = run_in(Path::new(SAW), &["fix", "."], repo, &home.variables());
    String::from_utf8_lossy(&done.stdout).into_owned() + &done.said()
}

#[test]
fn a_committed_payload_read_through_a_linked_folder_keeps_the_checkout_from_being_clean() {
    let (home, repo, outside) = infected("fix-link-payload");
    fs::rename(repo.join("lib"), outside.join("lib")).unwrap();
    link("../outside/lib", repo.join("lib"));
    let said = fixed(&home, &repo);
    assert!(said.contains("your checkout is not clean — 1 confirmed file(s) are still in it"), "{said}");
    assert!(said.contains("left for you to check, because it is reached through a link: lib/born.js"), "{said}");
    assert!(repo.join("lib").is_symlink() && outside.join("lib/born.js").exists());
}

#[test]
fn a_linked_folder_that_holds_a_clean_file_there_leaves_no_confirmed_finding() {
    let (home, repo, outside) = infected("fix-link-clean");
    fs::remove_dir_all(repo.join("lib")).unwrap();
    write(outside.join("lib/born.js"), "module.exports = 1;\n");
    link("../outside/lib", repo.join("lib"));
    let said = fixed(&home, &repo);
    assert!(said.contains(NONE_CONFIRMED) && said.contains(LINK_TO_REVIEW) && !said.contains("reached through a link"), "{said}");
}

#[test]
fn a_payload_a_link_in_the_linked_folder_leads_to_is_named() {
    let (home, repo, outside) = infected("fix-link-in-link");
    fs::rename(repo.join("lib"), outside.join("lib")).unwrap();
    fs::rename(outside.join("lib/born.js"), outside.join("lib/real.js")).unwrap();
    link("real.js", outside.join("lib/born.js"));
    link("../outside/lib", repo.join("lib"));
    let said = fixed(&home, &repo);
    assert!(said.contains("your checkout is not clean") && said.contains("reached through a link: lib/born.js"), "{said}");
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "the socket path is longer than the system allows")]
fn a_linked_folder_that_leads_to_no_file_leaves_no_confirmed_finding() {
    let place = |named: &str| -> (Home, PathBuf, PathBuf) {
        let (home, repo, outside) = infected(named);
        fs::remove_dir_all(repo.join("lib")).unwrap();
        (home, repo, outside)
    };
    let pipe = place("fix-link-pipe");
    fs::create_dir(pipe.2.join("lib")).unwrap();
    let made = run_in(Path::new("/bin/sh"), &["-c", "mkfifo lib/born.js"], &pipe.2, &pipe.0.variables());
    assert!(made.success(), "{}", made.said());
    link("../outside/lib", pipe.1.join("lib"));
    let socket = place("fix-link-socket");
    fs::create_dir(socket.2.join("lib")).unwrap();
    let _listening = unix_socket::socket_at(&socket.2.join("lib/born.js"));
    link("../outside/lib", socket.1.join("lib"));
    let too_long = place("fix-link-long-name");
    link(&format!("../outside/{}", "n".repeat(300)), too_long.1.join("lib"));
    let looped = place("fix-link-loop");
    link("lib", looped.1.join("lib"));
    let file = place("fix-link-file");
    write(file.2.join("lib"), "a file\n");
    link("../outside/lib", file.1.join("lib"));
    for ((home, repo, _), checkout) in [(pipe, NONE_CONFIRMED), (socket, NONE_CONFIRMED), (too_long, CLEAN), (looped, CLEAN), (file, CLEAN)] {
        let said = fixed(&home, &repo);
        assert!(said.contains(checkout) && !said.contains("reached through a link"), "{said}");
    }
}

#[test]
fn a_linked_folder_that_cannot_be_read_is_named_once() {
    use std::os::unix::fs::PermissionsExt;

    let (home, repo, outside) = infected("fix-link-unreadable");
    write(repo.join("lib/other.js"), "module.exports = 1;\n");
    commit(&home, &repo);
    fs::rename(repo.join("lib"), outside.join("lib")).unwrap();
    link("../outside/lib", repo.join("lib"));
    let allow = |mode: u32| fs::set_permissions(outside.join("lib"), fs::Permissions::from_mode(mode)).unwrap();
    allow(0o000);
    let readable_anyway = fs::read_dir(outside.join("lib")).is_ok();
    let said = fixed(&home, &repo);
    allow(0o755);
    assert!(readable_anyway || said.contains("your checkout is not clean") && said.contains("reached through a link: lib\n"), "{said}");
}

#[test]
fn a_payload_anywhere_in_a_large_file_behind_a_link_is_named() {
    let filler = "// filler\n".repeat(600 * 1024);
    for (before, sample, after, clean) in [(&filler, payload(), &filler, false), (&filler, "\n".into(), &filler, true)] {
        let (home, repo, outside) = infected("fix-link-large");
        fs::rename(repo.join("lib"), outside.join("lib")).unwrap();
        write(outside.join("lib/born.js"), &format!("{before}{sample}{after}"));
        link("../outside/lib", repo.join("lib"));
        let said = fixed(&home, &repo);
        assert_eq!((said.contains(NONE_CONFIRMED), said.contains("reached through a link: lib/born.js")), (clean, !clean), "{said}");
    }
}

#[test]
fn a_large_picture_behind_a_link_is_not_called_a_payload() {
    let (home, repo, outside) = infected("fix-link-picture");
    let picture = [b"\x89PNG\r\n\x1a\n".to_vec(), vec![0; 6 * 1024 * 1024], "const next = () => 1;\n".repeat(400 * 1024).into_bytes()].concat();
    fs::remove_file(repo.join(PAYLOAD)).unwrap();
    fs::write(repo.join("lib/photo.png"), &picture).unwrap();
    commit(&home, &repo);
    assert!(fixed(&home, &repo).contains("your checkout is clean"));
    fs::rename(repo.join("lib"), outside.join("lib")).unwrap();
    link("../outside/lib", repo.join("lib"));
    let said = fixed(&home, &repo);
    assert!(said.contains(NONE_CONFIRMED) && said.contains(LINK_TO_REVIEW) && !said.contains("photo.png"), "{said}");
}

#[test]
fn a_lockfile_in_the_repository_is_not_named_again_by_a_link_beside_it() {
    let (home, repo, _) = infected("fix-link-alias");
    write(repo.join("app/index.js"), "module.exports = 1;\n");
    write(repo.join(".gitignore"), "package-lock.json\n");
    commit(&home, &repo);
    write(repo.join("app/package-lock.json"), "{}\n");
    link("app", repo.join("alias"));
    let said = fixed(&home, &repo);
    assert!(said.contains("1 confirmed file(s) are still in it") && !said.contains("reached through a link"), "{said}");
}

#[test]
fn a_lockfile_and_packages_behind_a_link_are_named_and_stay() {
    let (home, repo, outside) = infected("fix-link-installed");
    write(repo.join("app/package-lock.json"), "{}\n");
    write(repo.join("app/site/yarn.lock"), "\n");
    link("../outside/yarn.lock", repo.join("yarn.lock"));
    commit(&home, &repo);
    write(outside.join("yarn.lock"), "\n");
    fs::rename(repo.join("app"), outside.join("app")).unwrap();
    write(outside.join("app/node_modules/x/index.js"), "\n");
    link("../outside/app", repo.join("app"));
    let said = fixed(&home, &repo);
    let named = "left for you to check, because it is reached through a link: app/node_modules, app/package-lock.json, app/site/yarn.lock";
    assert!(said.contains("your checkout is not clean") && said.contains(named), "{said}");
    assert!(outside.join("yarn.lock").exists() && outside.join("app/node_modules/x/index.js").exists() && outside.join("app/package-lock.json").exists());
}

#[test]
fn what_a_fix_would_leave_in_the_checkout_itself_is_not_named_behind_a_link() {
    let (home, repo, outside) = infected("fix-link-not-cleared");
    write(repo.join("web/build/yarn.lock"), "\n");
    commit(&home, &repo);
    fs::rename(repo.join("web/build"), outside.join("built")).unwrap();
    link("../../outside/built", repo.join("web/build"));
    for held in ["app/yarn.lock", "tool/.pnp.cjs", "tool/.yarn/cache/x.zip", "dist/node_modules/x/index.js"] {
        write(outside.join(held), "\n");
    }
    for folder in ["app", "tool", "dist"] {
        link(&format!("../outside/{folder}"), repo.join(folder));
    }
    let said = fixed(&home, &repo);
    assert!(said.contains("your checkout is not clean — 1 confirmed file(s) are still in it") && !said.contains("reached through a link"), "{said}");
    assert!(outside.join("dist/node_modules/x/index.js").exists() && !repo.join("dist").is_symlink());
}

#[test]
fn a_lockfile_linked_to_no_file_is_not_named() {
    let (home, repo, _) = infected("fix-link-lockfile-nowhere");
    link("/dev/null", repo.join("yarn.lock"));
    let said = fixed(&home, &repo);
    assert!(said.contains("your checkout is") && !said.contains("reached through a link"), "{said}");
}

#[test]
fn old_copies_behind_a_link_are_named() {
    for (link_at, target) in [(".saw", "../outside"), (".saw/rollback", "../../outside/rollback"), (".saw/rollback/lib", "../../../outside/rollback/lib")] {
        let (home, repo, outside) = infected("fix-link-copies");
        fs::remove_dir_all(repo.join("lib")).unwrap();
        commit(&home, &repo);
        write(outside.join("rollback/lib/born.js"), &payload());
        link(target, repo.join(link_at));
        let said = fixed(&home, &repo);
        let named = if link_at == ".saw" { ".saw/rollback" } else { link_at };
        assert!(said.contains(&format!("left for you to check, because it is reached through a link: {named}\n")), "{link_at}: {said}");
        assert!(outside.join("rollback/lib/born.js").exists());
    }
}
