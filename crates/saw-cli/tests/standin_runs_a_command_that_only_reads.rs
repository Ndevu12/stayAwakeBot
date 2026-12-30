#![cfg(unix)]
//! Under governed git with no terminal, a command that only reads the repository or writes to the
//! output runs, and one that writes a file saw does not check is left undone with the reason.

mod support;

use saw_platform::sandbox::Isolated;
use support::kept::Home;

#[test]
fn a_bundle_read_and_a_bundle_or_archive_to_the_output_run_under_governed_git() {
    let home = Home::new(Isolated::new("standin-only-reads").unwrap());
    let repo = home.repository("repo");
    let bundle = home.dir.join("saved.bundle").display().to_string();
    home.real(&repo, &["bundle", "create", "-q", &bundle, "--all"]);
    let verified = home.standin(&repo, &["bundle", "verify", "-q", &bundle]);
    assert!(verified.success(), "bundle verify: {}", verified.said());
    let heads = home.standin(&repo, &["bundle", "list-heads", &bundle]);
    assert!(heads.success() && String::from_utf8_lossy(&heads.stdout).contains("refs/heads/main"), "bundle list-heads: {}", heads.said());
    let archived = home.standin(&repo, &["archive", "--format=tar", "HEAD"]);
    assert!(archived.success() && !archived.stdout.is_empty(), "archive: {}", archived.said());
    let streamed = home.standin(&repo, &["bundle", "create", "-q", "-", "--all"]);
    assert!(streamed.success() && streamed.stdout.starts_with(b"# v"), "bundle create to the output: {}", streamed.said());
    let kept = home.dir.join("streamed.bundle");
    std::fs::write(&kept, &streamed.stdout).unwrap();
    home.real(&repo, &["bundle", "verify", "-q", &kept.display().to_string()]);
    let listed = home.standin(&repo, &["worktree", "list"]);
    assert!(listed.success() && String::from_utf8_lossy(&listed.stdout).contains("repo"), "worktree list: {}", listed.said());
}

#[test]
fn a_bundle_create_and_an_archive_to_a_file_are_left_undone_with_the_reason() {
    let home = Home::new(Isolated::new("standin-writes-a-file").unwrap());
    let repo = home.repository("repo");
    let (bundle, archive, opened) = (home.dir.join("new.bundle"), home.dir.join("copy.tar"), home.dir.join("opened"));
    let bundle_text = bundle.display().to_string();
    let archive_text = archive.display().to_string();
    let opened_option = format!("--output={}", opened.display());
    let written: [(&[&str], &std::path::Path, &str); 3] = [
        (&["bundle", "create", "-q", &bundle_text, "--all"], &bundle, "writes a file saw does not check; have git write it to standard output instead"),
        (&["bundle", "create", "-q", "-", &opened_option, "--all"], &opened, "writes a file saw does not check; have git write it to standard output instead"),
        (&["archive", "-o", &archive_text, "HEAD"], &archive, "writes a file saw does not check; have git write it to standard output instead"),
    ];
    for (args, file, reason) in written {
        let done = home.standin(&repo, args);
        assert!(!done.success() && !file.exists(), "{args:?} ran: {}", done.said());
        assert!(done.said().contains(reason), "{args:?} gave no reason: {}", done.said());
    }
}
